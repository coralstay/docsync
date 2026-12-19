# ---
# title: test-facts-and-parsers
# description: L1 2-평면 사실 원장·오프라인 XML/JSON 파서·원시 재파싱 위조 탐지 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] facts.v1.json의 결정론성, ArchUnit 동적 분모(JUnit XML 기반), Decimal 반올림, 그리고
#   facts 수치 위조를 --check가 원시 파일 재파싱으로 반드시 잡아내는지 검증해야 한다.
# [동작] 임시 저장소에 JUnit/JaCoCo/PIT/Vitest/Trivy 픽스처를 생성해
#   수집·검증·위조 탐지 및 템플릿 치환을 테스트한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_facts_and_parsers.py 통과로 확인한다.
# [한계] 실제 외부 빌드 도구(Gradle/pytest) 실행은 포함하지 않고 원시 출력 파싱 계층만 검증한다.

"""Unit tests for facts ledger, XML/JSON parsers, and tamper detection."""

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
    (root / "raw/ebpf.json").write_text(
        json.dumps(
            {
                "pillar1_bpf_profiling": {"ringbuf_drops": 0, "total_bpf_memlock_mib": 21.21},
                "pillar2_kretprobe_nmissed": {"all_zero_nmissed": True},
                "pillar3_openloop_sla": {"rated_sla_rps": 1000, "max_zero_drop_rps": 8000},
            }
        ),
        encoding="utf-8",
    )
    manifest = {
        "schema_version": 2,
        "repository": "coralstay/sample",
        "project_type": "web_service",
        "raw_collectors": [
            {"id": "junit", "parser": "junit_dir", "raw_path": "raw/junit", "title": "JUnit"},
            {"id": "jacoco", "parser": "jacoco_xml", "raw_path": "raw/jacoco.xml", "title": "JaCoCo"},
            {"id": "pit", "parser": "pitest_xml", "raw_path": "raw/pit.xml", "title": "PIT", "min_score": 60.0},
            {"id": "vitest", "parser": "vitest_json", "raw_path": "raw/vitest.json", "title": "Vitest"},
            {"id": "trivy", "parser": "trivy_config_json", "raw_path": "raw/trivy.json", "title": "Trivy"},
            {"id": "ebpf_sla", "parser": "ebpf_sla_json", "raw_path": "raw/ebpf.json", "title": "eBPF SLA"},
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
            self.assertEqual(facts["live_code"], {})
            junit_snap = [item for item in facts["snapshots"] if item["id"] == "junit"][0]
            self.assertEqual(junit_snap["metrics"]["archunit_passed"], 23)
            self.assertEqual(junit_snap["metrics"]["archunit_total"], 23)
            pit_snap = [item for item in facts["snapshots"] if item["id"] == "pit"][0]
            self.assertEqual(pit_snap["metrics"]["score_percent"], 66.67)
            ebpf_snap = [item for item in facts["snapshots"] if item["id"] == "ebpf_sla"][0]
            self.assertEqual(ebpf_snap["status"], "PASS")
            self.assertEqual(ebpf_snap["metrics"]["max_zero_drop_rps"], 8000)

            write_facts_and_evidence(root, manifest, facts, evidence)
            self.assertEqual(verify_facts_integrity(root, manifest), [])
            self.assertEqual(write_or_check_verification_doc(root, manifest, facts, evidence, check_only=False), [])
            self.assertEqual(write_or_check_verification_doc(root, manifest, facts, evidence, check_only=True), [])

            tampered = dict(facts)
            tampered["overall_status"] = "FAIL"
            (root / manifest.facts_output).write_text(json.dumps(tampered, sort_keys=True), encoding="utf-8")
            findings = verify_facts_integrity(root, manifest)
            codes = {item.code for item in findings}
            self.assertIn("FACTS_DERIVATION_MISMATCH", codes)
            self.assertIn("FACTS_DIGEST_MISMATCH", codes)

    def test_template_rendering_from_facts(self) -> None:
        facts = {
            "snapshots": [{"id": "junit", "metrics": {"passed": 89, "tests": 89, "archunit_total": 23}}],
            "repositories": [
                {
                    "slug": "pdf-flow-server",
                    "passed_snapshots": 13,
                    "snapshot_count": 13,
                    "snapshots": [{"id": "pytest", "metrics": {"passed": 93, "tests": 93}}],
                }
            ],
        }
        rendered = render_template_from_facts(
            "JUnit {snapshots.junit.metrics.passed}/{snapshots.junit.metrics.tests} · "
            "ArchUnit {snapshots.junit.metrics.archunit_total} · "
            "PF {repositories.pdf-flow-server.snapshots.pytest.metrics.passed}/"
            "{repositories.pdf-flow-server.snapshots.pytest.metrics.tests} "
            "({repositories.pdf-flow-server.passed_snapshots}/{repositories.pdf-flow-server.snapshot_count})",
            facts,
        )
        self.assertEqual(rendered, "JUnit 89/89 · ArchUnit 23 · PF 93/93 (13/13)")


if __name__ == "__main__":
    unittest.main()
