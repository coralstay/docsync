# ---
# title: docsync_core-facts
# description: L1 2-평면 사실 원장(facts.v1.json + evidence.v1.json) 생성·원시 산출물 재파싱 무결성 검증·템플릿 해석기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-28'
# ---
# [왜] 타임스탬프·실행 ID·호스트명이 facts.v1.json에 섞이면 매 실행마다 불필요한 diff가 발생하고,
#   정규식 코드 추출은 구문 변형에 취약하다. 구조화된 원시 테스트 산출물(XML/JSON)만 재파싱해야 한다.
# [동작] 순수 오프라인 원시 파서만 실행해 결정론적 facts.v1.json과 evidence.v1.json을 분리 생성하고,
#   verify 시 원시 파일을 직접 재파싱해 위조 여부를 대조한다.
# [확인] tests/test_facts_and_parsers.py에서 정상 수집·위조 탐지·유출 차단 테스트로 검증한다.
# [한계] 오프라인 결정론을 위해 원시 도구를 직접 실행하지 않으며 이미 생성된 원시 XML/JSON만 파싱한다.

"""Two-plane facts ledger builder, re-parse verifier, and safe template resolver."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

from docsync_core import SCHEMA_VERSION
from docsync_core.io_guard import (
    atomic_write_text,
    canonical_json_text,
    safe_load_json,
    sha256_bytes,
)
from docsync_core.models import (
    CollectorSpec,
    DocsyncManifest,
    Finding,
    ParsedCollectorResult,
)
from docsync_core.parsers_json import (
    parse_actionlint_json,
    parse_cli_audit_json,
    parse_coverage_py_json,
    parse_exit_code_json,
    parse_gitleaks_json,
    parse_helm_lint_json,
    parse_kubeconform_json,
    parse_mut_audit_json,
    parse_ops_summary_json,
    parse_ruff_json,
    parse_terraform_test_jsonl,
    parse_terraform_validate_json,
    parse_trivy_config_json,
    parse_vitest_json,
)
from docsync_core.parsers_systems import parse_ebpf_sla_json
from docsync_core.parsers_tracked import parse_json_scalars, parse_tracked_values_json
from docsync_core.parsers_xml import (
    parse_jacoco_xml,
    parse_junit_dir,
    parse_junit_file,
    parse_pitest_xml,
)
from docsync_core.redaction import find_egress_leaks, sanitize_json_value

ParserFunc = Callable[[Path, CollectorSpec], ParsedCollectorResult]

PARSER_REGISTRY: dict[str, ParserFunc] = {
    "junit_dir": parse_junit_dir,
    "junit_file": parse_junit_file,
    "jacoco_xml": parse_jacoco_xml,
    "pitest_xml": parse_pitest_xml,
    "coverage_py_json": parse_coverage_py_json,
    "mut_audit_json": parse_mut_audit_json,
    "vitest_json": parse_vitest_json,
    "ruff_json": parse_ruff_json,
    "gitleaks_json": parse_gitleaks_json,
    "trivy_config_json": parse_trivy_config_json,
    "helm_lint_json": parse_helm_lint_json,
    "kubeconform_json": parse_kubeconform_json,
    "terraform_validate_json": parse_terraform_validate_json,
    "terraform_test_jsonl": parse_terraform_test_jsonl,
    "actionlint_json": parse_actionlint_json,
    "exit_code_json": parse_exit_code_json,
    "ops_summary_json": parse_ops_summary_json,
    "cli_audit_json": parse_cli_audit_json,
    "ebpf_sla_json": parse_ebpf_sla_json,
    "tracked_values_json": parse_tracked_values_json,
    "json_scalars": parse_json_scalars,
}

TEMPLATE_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_.-]+)(:,)?\}")


def _compute_overall_status(snapshots: list[dict[str, Any]]) -> str:
    statuses = {str(item.get("status", "PASS")) for item in snapshots}
    if "FAIL" in statuses:
        return "FAIL"
    if "WARN" in statuses:
        return "WARN"
    return "PASS"


def _run_collector(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult | None:
    parser = PARSER_REGISTRY[spec.parser]
    try:
        return parser(repo_root, spec)
    except FileNotFoundError:
        if spec.optional:
            return None
        raise


def build_facts_and_evidence(
    repo_root: Path,
    manifest: DocsyncManifest,
    *,
    observed_commit_sha: str = "",
    observed_date: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Collect offline structured raw snapshots into canonical facts and evidence."""
    snapshots: list[dict[str, Any]] = []
    evidence_entries: list[dict[str, Any]] = []
    for spec in sorted(manifest.raw_collectors, key=lambda item: item.collector_id):
        parsed = _run_collector(repo_root, spec)
        if parsed is None:
            continue
        clean_metrics = sanitize_json_value(parsed.metrics)
        snapshots.append(
            {
                "id": parsed.collector_id,
                "kind": parsed.kind,
                "title": parsed.title,
                "status": parsed.status,
                "metrics": clean_metrics,
            }
        )
        entry: dict[str, Any] = {
            "id": parsed.collector_id,
            "parser": spec.parser,
            "raw_path": parsed.raw_path,
            "sha256": parsed.raw_sha256,
            "source": "collected",
        }
        if observed_commit_sha:
            entry["observed_commit_sha"] = observed_commit_sha
        if observed_date:
            entry["observed_date"] = observed_date
        if spec.max_age_days is not None:
            entry["max_age_days"] = spec.max_age_days
        evidence_entries.append(entry)
    facts_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "repository": manifest.repository,
        "license": manifest.repo_license,
        "overall_status": _compute_overall_status(snapshots),
        "live_code": {},
        "snapshots": snapshots,
    }
    facts_text = canonical_json_text(facts_payload)
    evidence_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "repository": manifest.repository,
        "facts_sha256": sha256_bytes(facts_text.encode("utf-8")),
        "entries": evidence_entries,
    }
    return facts_payload, evidence_payload


def write_facts_and_evidence(
    repo_root: Path,
    manifest: DocsyncManifest,
    facts_payload: dict[str, Any],
    evidence_payload: dict[str, Any],
) -> tuple[Path, Path]:
    """Atomically write canonical facts.v1.json and evidence.v1.json."""
    facts_text = canonical_json_text(facts_payload)
    evidence_text = canonical_json_text(evidence_payload)
    leaks = find_egress_leaks(facts_text, manifest.facts_output)
    leaks.extend(find_egress_leaks(evidence_text, manifest.evidence_output))
    if leaks:
        raise ValueError(f"Egress leak blocked before write: {leaks[0].code} at {leaks[0].path}")
    facts_path = atomic_write_text(repo_root, manifest.facts_output, facts_text)
    evidence_path = atomic_write_text(repo_root, manifest.evidence_output, evidence_text)
    return facts_path, evidence_path


def _compare_evidence_entries(
    committed_entries: list[dict[str, Any]],
    fresh_entries: list[dict[str, Any]],
    evidence_path: str,
) -> list[Finding]:
    findings: list[Finding] = []
    committed_map = {str(item.get("id")): item for item in committed_entries if isinstance(item, dict)}
    fresh_map = {str(item.get("id")): item for item in fresh_entries}
    for extra_id in sorted(set(committed_map) - set(fresh_map)):
        findings.append(
            Finding("EVIDENCE_EXTRA_ENTRY", "ERROR", evidence_path, 1, f"Extra entry: {extra_id}")
        )
    for collector_id, fresh in sorted(fresh_map.items()):
        existing = committed_map.get(collector_id)
        if existing is None:
            findings.append(
                Finding("EVIDENCE_MISSING", "ERROR", evidence_path, 1, f"Missing {collector_id}")
            )
            continue
        if (
            existing.get("sha256") != fresh.get("sha256")
            or existing.get("parser") != fresh.get("parser")
            or existing.get("raw_path") != fresh.get("raw_path")
        ):
            findings.append(
                Finding(
                    "EVIDENCE_DIGEST_DRIFT",
                    "ERROR",
                    evidence_path,
                    1,
                    f"Raw digest or metadata mismatch for {collector_id}",
                )
            )
    return findings


def verify_facts_integrity(repo_root: Path, manifest: DocsyncManifest) -> list[Finding]:
    """Re-parse raw evidence offline and verify exact derivation of facts.v1.json."""
    findings: list[Finding] = []
    try:
        committed_facts = safe_load_json(repo_root, manifest.facts_output)
        committed_evidence = safe_load_json(repo_root, manifest.evidence_output)
    except (FileNotFoundError, ValueError) as error:
        return [Finding("FACTS_LOAD_ERROR", "ERROR", manifest.facts_output, 1, str(error))]
    fresh_facts, fresh_evidence = build_facts_and_evidence(repo_root, manifest)
    if committed_facts != fresh_facts:
        findings.append(
            Finding(
                "FACTS_DERIVATION_MISMATCH",
                "ERROR",
                manifest.facts_output,
                1,
                "Committed facts.v1.json does not match re-parsed raw evidence",
            )
        )
    evidence_version = (
        committed_evidence.get("schema_version") if isinstance(committed_evidence, dict) else None
    )
    if type(evidence_version) is not int or evidence_version != SCHEMA_VERSION or (
        committed_evidence.get("repository") != manifest.repository
    ):
        findings.append(
            Finding("EVIDENCE_INVALID_ENVELOPE", "ERROR", manifest.evidence_output, 1, "Invalid envelope")
        )
    committed_text = canonical_json_text(committed_facts)
    expected_digest = sha256_bytes(committed_text.encode("utf-8"))
    if committed_evidence.get("facts_sha256") != expected_digest:
        findings.append(
            Finding(
                "FACTS_DIGEST_MISMATCH",
                "ERROR",
                manifest.evidence_output,
                1,
                "evidence.v1.json facts_sha256 does not match facts.v1.json",
            )
        )
    findings.extend(
        _compare_evidence_entries(
            committed_evidence.get("entries") or [],
            fresh_evidence.get("entries") or [],
            manifest.evidence_output,
        )
    )
    findings.extend(find_egress_leaks(committed_text, manifest.facts_output))
    findings.extend(
        find_egress_leaks(canonical_json_text(committed_evidence), manifest.evidence_output)
    )
    return findings


def _step_fact_segment(current: Any, segment: str, dotted_key: str) -> Any:
    if isinstance(current, dict) and segment in current:
        return current[segment]
    if isinstance(current, list):
        for entry in current:
            if not isinstance(entry, dict):
                continue
            if str(entry.get("id", "")) == segment or str(entry.get("slug", "")) == segment:
                return entry
    raise KeyError(f"Fact key not found: {dotted_key}")


def resolve_fact_value(facts: dict[str, Any], dotted_key: str) -> Any:
    """Resolve a dotted key across dicts and id/slug-keyed lists safely."""
    current: Any = facts
    for segment in dotted_key.split("."):
        current = _step_fact_segment(current, segment, dotted_key)
    return current


def render_template_from_facts(template: str, facts: dict[str, Any]) -> str:
    """Render safe {dotted.key} or {dotted.key:,} placeholders using facts without eval."""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        use_grouping = bool(match.group(2))
        resolved = resolve_fact_value(facts, key)
        if isinstance(resolved, bool):
            if use_grouping:
                raise ValueError(f"Comma format requires integer fact '{key}', got bool")
            return "true" if resolved else "false"
        if use_grouping:
            if not isinstance(resolved, int):
                raise ValueError(f"Comma format requires integer fact '{key}', got {type(resolved).__name__}")
            return f"{resolved:,}"
        return str(resolved)

    return TEMPLATE_PLACEHOLDER_RE.sub(_replace, template)
