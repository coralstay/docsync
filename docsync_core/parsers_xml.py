# ---
# title: docsync_core-parsers-xml
# description: 순수 오프라인 XML 원시 산출물 파서(JUnit 디렉터리·단일 JUnit·JaCoCo·PIT 변이 XML)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] JUnit·JaCoCo·PIT XML에서 테스트 수·통과 수·커버리지·변이 점수를 결정론적으로 추출하고
#   하드코딩 분모(/16)나 호스트명·소요시간 잡음을 원천 제거해야 한다.
# [동작] safe_parse_xml로 XML을 안전하게 파싱해 Decimal 반올림 수치와 정규화 SHA-256 해시를 반환한다.
# [확인] tests/test_facts_and_parsers.py에서 실제 XML 픽스처 및 변조 테스트로 검증한다.
# [한계] 실행 시간(time 속성)은 비결정적 잡음이므로 facts.v1.json 정규화 지표에서 의도적으로 제외한다.

"""Pure offline XML raw-report parsers (JUnit, JaCoCo, PIT)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from docsync_core.io_guard import (
    resolve_under_root,
    safe_parse_xml,
    safe_read_bytes,
    sha256_bytes,
)
from docsync_core.models import CollectorSpec, ParsedCollectorResult, quantize_percent


def _extract_junit_suite_counts(root: ET.Element, fallback_name: str) -> list[dict[str, Any]]:
    suites: list[dict[str, Any]] = []
    nodes = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
    for node in nodes:
        raw_name = node.attrib.get("name") or fallback_name
        short_name = raw_name.split(".")[-1]
        tests = int(node.attrib.get("tests", 0))
        failures = int(node.attrib.get("failures", 0))
        errors = int(node.attrib.get("errors", 0))
        skipped = int(node.attrib.get("skipped", 0))
        passed = max(0, tests - failures - errors - skipped)
        suites.append(
            {
                "suite": short_name,
                "tests": tests,
                "passed": passed,
                "failures": failures,
                "errors": errors,
                "skipped": skipped,
            }
        )
    return suites


def parse_junit_file(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse a single JUnit XML file into deterministic test_suite.v1 metrics."""
    payload = safe_read_bytes(repo_root, spec.raw_path)
    root = safe_parse_xml(repo_root, spec.raw_path)
    suites = _extract_junit_suite_counts(root, Path(spec.raw_path).stem)
    tests = sum(item["tests"] for item in suites)
    passed = sum(item["passed"] for item in suites)
    failures = sum(item["failures"] for item in suites)
    errors = sum(item["errors"] for item in suites)
    skipped = sum(item["skipped"] for item in suites)
    status = "PASS" if tests > 0 and failures == 0 and errors == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="test_suite.v1",
        title=spec.title,
        status=status,
        metrics={
            "tests": tests,
            "passed": passed,
            "failures": failures,
            "errors": errors,
            "skipped": skipped,
            "suites": len(suites),
        },
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(payload),
    )


def _sum_suite_field(suites: list[dict[str, Any]], field_name: str) -> int:
    return sum(int(item[field_name]) for item in suites)


def _aggregate_junit_metrics(suites: list[dict[str, Any]]) -> tuple[dict[str, Any], str]:
    tests = _sum_suite_field(suites, "tests")
    passed = _sum_suite_field(suites, "passed")
    failures = _sum_suite_field(suites, "failures")
    errors = _sum_suite_field(suites, "errors")
    skipped = _sum_suite_field(suites, "skipped")
    metrics: dict[str, Any] = {
        "tests": tests,
        "passed": passed,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "suites": len(suites),
    }
    arch_suites = [item for item in suites if "ArchitectureBoundary" in item["suite"]]
    if arch_suites:
        metrics["archunit_passed"] = _sum_suite_field(arch_suites, "passed")
        metrics["archunit_total"] = _sum_suite_field(arch_suites, "tests")
    status = "PASS" if tests > 0 and failures == 0 and errors == 0 else "FAIL"
    return metrics, status


def parse_junit_dir(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse a directory of JUnit XML files deterministically in sorted order."""
    target_dir = resolve_under_root(repo_root, spec.raw_path)
    if not target_dir.is_dir():
        raise FileNotFoundError(f"JUnit directory not found: {spec.raw_path}")
    xml_files = sorted(path for path in target_dir.glob("*.xml") if path.is_file())
    suites: list[dict[str, Any]] = []
    digest_chunks: list[bytes] = []
    for xml_path in xml_files:
        rel_path = str(xml_path.relative_to(repo_root.resolve()))
        payload = safe_read_bytes(repo_root, rel_path)
        digest_chunks.append(rel_path.encode("utf-8") + b"\x00" + payload)
        root = safe_parse_xml(repo_root, rel_path)
        suites.extend(_extract_junit_suite_counts(root, xml_path.stem))
    suites.sort(key=lambda item: item["suite"])
    metrics, status = _aggregate_junit_metrics(suites)
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="test_suite.v1",
        title=spec.title,
        status=status,
        metrics=metrics,
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(b"".join(digest_chunks)),
    )


def parse_jacoco_xml(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse JaCoCo XML line and branch coverage counters."""
    payload = safe_read_bytes(repo_root, spec.raw_path)
    root = safe_parse_xml(repo_root, spec.raw_path)
    counters: dict[str, tuple[int, int]] = {}
    for child in root:
        if child.tag == "counter":
            counter_type = child.attrib.get("type", "")
            missed = int(child.attrib.get("missed", 0))
            covered = int(child.attrib.get("covered", 0))
            counters[counter_type] = (covered, covered + missed)
    lines_covered, lines_total = counters.get("LINE", (0, 0))
    branches_covered, branches_total = counters.get("BRANCH", (0, 0))
    line_percent = quantize_percent(lines_covered, lines_total)
    branch_percent = quantize_percent(branches_covered, branches_total)
    floor = spec.min_score if spec.min_score is not None else 80.0
    status = "PASS" if lines_total > 0 and line_percent >= floor else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="coverage.v1",
        title=spec.title,
        status=status,
        metrics={
            "lines_covered": lines_covered,
            "lines_total": lines_total,
            "line_percent": line_percent,
            "branches_covered": branches_covered,
            "branches_total": branches_total,
            "branch_percent": branch_percent,
            "min_score_percent": floor,
        },
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(payload),
    )


def parse_pitest_xml(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse PIT mutations.xml into deterministic mutation.v1 metrics."""
    payload = safe_read_bytes(repo_root, spec.raw_path)
    root = safe_parse_xml(repo_root, spec.raw_path)
    generated = 0
    killed = 0
    survived = 0
    no_coverage = 0
    timed_out = 0
    for mutation in root.findall("mutation"):
        generated += 1
        outcome = mutation.attrib.get("status", "")
        if outcome in {"KILLED", "MEMORY_ERROR", "RUN_ERROR"}:
            killed += 1
        elif outcome == "TIMED_OUT":
            killed += 1
            timed_out += 1
        elif outcome == "NO_COVERAGE":
            no_coverage += 1
        else:
            survived += 1
    score = quantize_percent(killed, generated)
    floor = spec.min_score if spec.min_score is not None else 80.0
    status = "PASS" if generated > 0 and score >= floor else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="mutation.v1",
        title=spec.title,
        status=status,
        metrics={
            "total_mutants": generated,
            "killed": killed,
            "survived": survived,
            "no_coverage": no_coverage,
            "timeout": timed_out,
            "score_percent": score,
            "min_score_percent": floor,
        },
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(payload),
    )
