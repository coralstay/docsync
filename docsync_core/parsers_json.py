# ---
# title: docsync_core-parsers-json
# description: 순수 오프라인 JSON/JSONL 원시 산출물 파서(coverage·mut-audit·Vitest·Ruff·gitleaks·Trivy·Helm·kubeconform·Terraform·actionlint·ops·cli-audit)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 언어·도구마다 제각각인 JSON/JSONL 원시 출력을 순수 오프라인 함수로 정규화해
#   facts.v1.json 재파싱 검증(--check 위조 차단)과 다중 저장소 공통 렌더링을 가능하게 해야 한다.
# [동작] safe_load_json으로 원시 파일을 안전하게 파싱하고 Decimal 반올림과 결정론적 판정을 반환한다.
# [확인] tests/test_facts_and_parsers.py에서 실제 저장소 원시 파일 픽스처로 검증한다.
# [한계] 도구별 비결정적 메타(ReportID·CreatedAt·startTime·elapsed)는 정규화 지표에서 제외한다.

"""Pure offline JSON/JSONL raw-report parsers for docsync."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from docsync_core.io_guard import (
    safe_load_json,
    safe_load_json_text,
    safe_read_bytes,
    safe_read_text,
    sha256_bytes,
)
from docsync_core.models import (
    CollectorSpec,
    ParsedCollectorResult,
    quantize_decimal,
    quantize_percent,
)


def _read_json_with_digest(repo_root: Path, raw_path: str) -> tuple[Any, str]:
    payload = safe_read_bytes(repo_root, raw_path)
    parsed = safe_load_json(repo_root, raw_path)
    return parsed, sha256_bytes(payload)


def parse_coverage_py_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse coverage.py JSON totals into coverage.v1 metrics."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    totals = data.get("totals") or {}
    statements = int(totals.get("num_statements", 0))
    covered_lines = int(totals.get("covered_lines", 0))
    branches = int(totals.get("num_branches", 0))
    covered_branches = int(totals.get("covered_branches", 0))
    line_percent = quantize_percent(covered_lines, statements)
    branch_percent = quantize_percent(covered_branches, branches)
    combined = quantize_percent(covered_lines + covered_branches, statements + branches)
    floor = spec.min_score if spec.min_score is not None else 80.0
    status = "PASS" if statements > 0 and combined >= floor else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="coverage.v1",
        title=spec.title,
        status=status,
        metrics={
            "lines_covered": covered_lines,
            "lines_total": statements,
            "line_percent": line_percent,
            "branches_covered": covered_branches,
            "branches_total": branches,
            "branch_percent": branch_percent,
            "combined_percent": combined,
            "min_score_percent": floor,
        },
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_mut_audit_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse mut-audit.py JSON report into mutation.v1 metrics."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    summary = data.get("summary") or {}
    total = int(summary.get("total_candidates", 0))
    killed = int(summary.get("killed", 0))
    survived = int(summary.get("survived", 0))
    timeout = int(summary.get("timeout", 0))
    equivalent = int(summary.get("equivalent", 0))
    uncovered = int(summary.get("uncovered_skip", 0))
    score = quantize_percent(killed + timeout, max(1, total - equivalent)) if total > 0 else 0.0
    floor = (
        spec.min_score
        if spec.min_score is not None
        else float(data.get("min_score_percent", 75.0))
    )
    targets = sorted(str(item) for item in (data.get("target_files") or []))
    status = "PASS" if total > 0 and score >= floor else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="mutation.v1",
        title=spec.title,
        status=status,
        metrics={
            "total_mutants": total,
            "killed": killed,
            "survived": survived,
            "timeout": timeout,
            "equivalent": equivalent,
            "no_coverage": uncovered,
            "score_percent": score,
            "min_score_percent": floor,
            "target_count": len(targets),
        },
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_vitest_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse Vitest JSON report into test_suite.v1 metrics."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    tests = int(data.get("numTotalTests", 0))
    passed = int(data.get("numPassedTests", 0))
    failed = int(data.get("numFailedTests", 0))
    suites = int(data.get("numTotalTestSuites", 0))
    status = "PASS" if bool(data.get("success", False)) and failed == 0 and tests > 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="test_suite.v1",
        title=spec.title,
        status=status,
        metrics={
            "tests": tests,
            "passed": passed,
            "failures": failed,
            "errors": 0,
            "skipped": max(0, tests - passed - failed),
            "suites": suites,
        },
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_ruff_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse Ruff JSON diagnostics list (fail-closed on non-list)."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    if not isinstance(data, list):
        raise ValueError(f"Ruff JSON must be a list: {spec.raw_path}")
    security_count = sum(
        1 for item in data if isinstance(item, dict) and str(item.get("code", "")).startswith("S")
    )
    status = "PASS" if len(data) == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="policy_check.v1",
        title=spec.title,
        status=status,
        metrics={"violations": len(data), "security_s_violations": security_count},
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_gitleaks_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse gitleaks JSON findings array into security_findings.v1 metrics (fail-closed)."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    if not isinstance(data, list):
        raise ValueError(f"gitleaks JSON must be a list: {spec.raw_path}")
    findings = len(data)
    status = "PASS" if findings == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="security_findings.v1",
        title=spec.title,
        status=status,
        metrics={"findings": findings},
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_trivy_config_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse Trivy config JSON misconfiguration summary (fail-closed)."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        raise ValueError(f"Trivy config JSON missing Results list: {spec.raw_path}")
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    passed_checks = 0
    for result in data["Results"]:
        summary = result.get("MisconfSummary") or {}
        passed_checks += int(summary.get("Successes", 0))
        for finding in result.get("Misconfigurations") or []:
            severity = str(finding.get("Severity", "")).upper()
            if severity in counts:
                counts[severity] += 1
    status = "PASS" if counts["CRITICAL"] == 0 and counts["HIGH"] == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="security_findings.v1",
        title=spec.title,
        status=status,
        metrics={
            "passed_checks": passed_checks,
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
        },
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_helm_lint_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse Helm lint summary JSON."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    charts = data.get("charts") or []
    passed = sum(1 for chart in charts if bool(chart.get("ok", False)))
    failed = len(charts) - passed
    status = "PASS" if len(charts) > 0 and failed == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="policy_check.v1",
        title=spec.title,
        status=status,
        metrics={"total": len(charts), "passed": passed, "failed": failed},
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_kubeconform_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse kubeconform JSON summary."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    resources = data.get("resources") or []
    valid = sum(1 for item in resources if item.get("status") == "statusValid")
    skipped = sum(1 for item in resources if item.get("status") == "statusSkipped")
    invalid = len(resources) - valid - skipped
    status = "PASS" if valid > 0 and invalid == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="policy_check.v1",
        title=spec.title,
        status=status,
        metrics={"resources": len(resources), "valid": valid, "skipped": skipped, "invalid": invalid},
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_terraform_validate_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse terraform validate -json output."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    is_valid = bool(data.get("valid", False))
    errors = int(data.get("error_count", 0))
    warnings = int(data.get("warning_count", 0))
    status = "PASS" if is_valid and errors == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="policy_check.v1",
        title=spec.title,
        status=status,
        metrics={"valid": is_valid, "errors": errors, "warnings": warnings},
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_terraform_test_jsonl(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse terraform test -json JSONL stream."""
    payload = safe_read_bytes(repo_root, spec.raw_path)
    text = safe_read_text(repo_root, spec.raw_path)
    passed = 0
    failed = 0
    errored = 0
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        entry = safe_load_json_text(raw_line)
        if isinstance(entry, dict) and entry.get("type") == "test_summary":
            summary = entry.get("test_summary") or {}
            passed = int(summary.get("passed", 0))
            failed = int(summary.get("failed", 0))
            errored = int(summary.get("errored", 0))
    status = "PASS" if passed > 0 and failed == 0 and errored == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="policy_check.v1",
        title=spec.title,
        status=status,
        metrics={"passed": passed, "failed": failed, "errored": errored},
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(payload),
    )


def parse_actionlint_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse actionlint JSON findings array (fail-closed)."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    if not isinstance(data, list):
        raise ValueError(f"actionlint JSON must be a list: {spec.raw_path}")
    errors = len(data)
    status = "PASS" if errors == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="policy_check.v1",
        title=spec.title,
        status=status,
        metrics={"errors": errors},
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_exit_code_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse simple {exit_code: int} tool execution capture (reject booleans)."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    if not isinstance(data, dict):
        raise ValueError(f"exit_code JSON must be an object: {spec.raw_path}")
    raw_code = data.get("exit_code")
    if type(raw_code) is not int:
        raise ValueError(f"exit_code must be an integer: {spec.raw_path}")
    exit_code = raw_code
    status = "PASS" if exit_code == 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="policy_check.v1",
        title=spec.title,
        status=status,
        metrics={"exit_code": exit_code},
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def _extract_ops_check_metrics(checks: list[dict[str, Any]], metrics: dict[str, Any]) -> None:
    for check in checks:
        check_id = str(check.get("id") or "")
        inner = check.get("metrics") or {}
        if check_id == "live_pricing" and "baseline_monthly_gross_usd" in inner:
            metrics["monthly_gross_usd"] = quantize_decimal(inner["baseline_monthly_gross_usd"])
            metrics["monthly_net_usd"] = quantize_decimal(inner["baseline_monthly_net_usd"])
        elif check_id == "live_pricing" and "monthly_total_usd" in inner:
            metrics["monthly_gross_usd"] = quantize_decimal(inner["monthly_total_usd"])
            metrics["monthly_net_usd"] = quantize_decimal(inner["monthly_total_usd"])
        elif check_id == "supply_chain":
            metrics["npm_critical"] = int(inner.get("npm_critical", 0))
            metrics["npm_high"] = int(inner.get("npm_high", 0))


def parse_ops_summary_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse deterministic summary slice of an existing ops-reports/summary.json."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    checks = data.get("checks") or []
    passed = sum(1 for item in checks if item.get("status") == "PASS")
    total = len(checks)
    default_status = "PASS" if passed == total and total > 0 else "WARN"
    overall = str(data.get("overall_status") or default_status)
    metrics: dict[str, Any] = {"checks_passed": passed, "checks_total": total}
    _extract_ops_check_metrics(checks, metrics)
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="ops_snapshot.v1",
        title=spec.title,
        status=overall if overall in {"PASS", "WARN", "FAIL"} else "WARN",
        metrics=metrics,
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )


def parse_cli_audit_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse cli-audit 6-key JSON envelope output."""
    data, digest = _read_json_with_digest(repo_root, spec.raw_path)
    summary = data.get("summary") or {}
    verdict = str(data.get("verdict") or "FAIL")
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="cli_audit.v1",
        title=spec.title,
        status=verdict if verdict in {"PASS", "WARN", "FAIL"} else "FAIL",
        metrics={
            "pass": int(summary.get("pass", 0)),
            "warn": int(summary.get("warn", 0)),
            "fail": int(summary.get("fail", 0)),
        },
        raw_path=spec.raw_path,
        raw_sha256=digest,
    )
