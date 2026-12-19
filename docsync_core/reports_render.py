# ---
# title: docsync_core-reports-render
# description: 모든 저장소에 통일된 표준 문서 포맷 v1(DOCUMENT_FORMAT_SPEC)으로 VERIFICATION.md를 결정론적 렌더링·검증하는 모듈
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 저장소마다 VERIFICATION_REPORT.md의 절 구성·표 열·수치 서식이 달라 비교·자동 검증이 어렵고
#   기존 전체-파일 비교는 source-header B8(updated_date)과 충돌한다.
# [동작] facts.v1.json과 evidence.v1.json만 읽어 통일된 5절 표준 VERIFICATION.md를 생성하고,
#   --check 시 YAML 머리말을 제외한 본문 1:1 일치와 유출 0건을 검증한다.
# [확인] tests/test_facts_and_parsers.py와 tests/test_cli_contract.py로 검증한다.
# [한계] 도메인 고유 실험 서술은 각 저장소의 별도 문서에 두고 본 문서는 기계 실측 요약 정본만 렌더링한다.

"""Canonical unified-format Markdown renderer for VERIFICATION.md."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from docsync_core.io_guard import atomic_write_text, safe_read_text
from docsync_core.markdown_slots import split_frontmatter
from docsync_core.models import DocsyncManifest, Finding
from docsync_core.redaction import (
    escape_markdown_cell,
    find_egress_leaks,
    validate_single_line_yaml_scalar,
)


def format_snapshot_summary(kind: str, metrics: dict[str, Any]) -> str:
    """Format canonical single-cell summary text for a normalized snapshot kind."""
    if kind == "test_suite.v1":
        base = f"{metrics.get('passed', 0)}/{metrics.get('tests', 0)} 통과 ({metrics.get('suites', 0)} 스위트)"
        if "archunit_total" in metrics:
            return f"{base} · ArchUnit {metrics.get('archunit_passed', 0)}/{metrics['archunit_total']}"
        return base
    if kind == "coverage.v1":
        text = (
            f"줄 {metrics.get('line_percent', 0)}% ({metrics.get('lines_covered', 0)}/{metrics.get('lines_total', 0)})"
            f" · 분기 {metrics.get('branch_percent', 0)}%"
        )
        if "combined_percent" in metrics:
            return f"{text} · 종합 {metrics['combined_percent']}%"
        return text
    if kind == "mutation.v1":
        return (
            f"변이 {metrics.get('score_percent', 0)}% "
            f"({metrics.get('killed', 0)}/{metrics.get('total_mutants', 0)} 사멸)"
        )
    if kind == "security_findings.v1":
        if "passed_checks" in metrics:
            return (
                f"통과 {metrics.get('passed_checks', 0)}건 · "
                f"CRITICAL {metrics.get('critical', 0)} / HIGH {metrics.get('high', 0)}"
            )
        return f"발견 {metrics.get('findings', 0)}건"
    if kind == "ops_snapshot.v1":
        gross = metrics.get("monthly_gross_usd", "-")
        net = metrics.get("monthly_net_usd", "-")
        return f"운영 {metrics.get('checks_passed', 0)}/{metrics.get('checks_total', 0)} · 월 정가 ${gross} / 실부담 ${net}"
    if kind == "cli_audit.v1":
        return f"통과 {metrics.get('pass', 0)} · 경고 {metrics.get('warn', 0)} · 실패 {metrics.get('fail', 0)}"
    return ", ".join(f"{key}={value}" for key, value in sorted(metrics.items()))


def _append_runtime_rows(live_code: dict[str, Any], rows: list[str]) -> None:
    gradle = live_code.get("gradle") or {}
    if "java_major" in gradle:
        rows.append(f"| **자바 런타임 (`Gradle`)** | `Java {gradle['java_major']}` |")
    if "spring_boot" in (gradle.get("dependencies") or {}):
        rows.append(f"| **Spring Boot** | `{gradle['dependencies']['spring_boot']}` |")
    npm = live_code.get("npm") or {}
    for package_name in ("next", "react", "typescript"):
        if package_name in npm:
            rows.append(f"| **프론트엔드 `{package_name}`** | `{npm[package_name]}` |")
    python_meta = live_code.get("python") or {}
    if "requires_python" in python_meta:
        spec = str(python_meta["requires_python"]).replace("`", "").replace("\n", " ").strip()
        rows.append(f"| **파이썬 요구 버전 (`pyproject.toml`)** | `{spec}` |")


def _render_live_code_rows(live_code: dict[str, Any]) -> list[str]:
    rows: list[str] = []
    if "archunit_rule_count" in live_code:
        rows.append(f"| **아키텍처 경계 규칙 (`@ArchTest`)** | `{live_code['archunit_rule_count']}개` |")
    if "tech_stack" in live_code:
        tech = live_code["tech_stack"]
        rows.append(
            f"| **기술 스택 카탈로그 (`catalog.json`)** | `{tech.get('tech_count', 0)}종` (`{tech.get('domain_count', 0)}개 영역`) |"
        )
    _append_runtime_rows(live_code, rows)
    if "makefile_targets" in live_code:
        rows.append(f"| **Makefile 선언 타깃 수** | `{len(live_code['makefile_targets'])}개` |")
    return rows


def _render_snapshot_rows(
    snapshots: list[dict[str, Any]], evidence_map: dict[str, dict[str, Any]]
) -> list[str]:
    rows: list[str] = []
    for snap in snapshots:
        snap_id = str(snap["id"])
        evidence_entry = evidence_map.get(snap_id) or {}
        summary_text = escape_markdown_cell(
            format_snapshot_summary(str(snap.get("kind", "")), snap.get("metrics") or {})
        )
        raw_path = escape_markdown_cell(str(evidence_entry.get("raw_path", "-")))
        digest = str(evidence_entry.get("sha256", ""))[:16]
        source = escape_markdown_cell(str(evidence_entry.get("source", "collected")))
        title = escape_markdown_cell(str(snap.get("title", snap_id)))
        rows.append(
            f"| **{title}** | `{snap.get('status', 'FAIL')}` | `{source}` | {summary_text} | `{raw_path}` | `{digest}...` |"
        )
    return rows


def _build_snapshot_section(
    snapshots: list[dict[str, Any]], evidence_map: dict[str, dict[str, Any]]
) -> list[str]:
    snap_rows = _render_snapshot_rows(snapshots, evidence_map)
    if not snap_rows:
        return ["- *(원시 스냅샷 수집기 없음 — 실시간 코드·매니페스트 검증 모드)*", ""]
    return [
        "| 검증 항목 | 판정 | 출처 | 기계 추출 수치 | 원시 경로 | `SHA-256` |",
        "| :--- | :---: | :---: | :--- | :--- | :--- |",
        *snap_rows,
        "",
    ]


def render_verification_markdown(
    manifest: DocsyncManifest,
    facts: dict[str, Any],
    evidence: dict[str, Any],
    *,
    date_str: str = "2026-12-19",
) -> str:
    """Render canonical 4-section VERIFICATION.md adhering to DOCUMENT_FORMAT_SPEC v1."""
    safe_repo = validate_single_line_yaml_scalar(manifest.repository, "repository")
    safe_license = validate_single_line_yaml_scalar(manifest.repo_license, "license")
    safe_date = validate_single_line_yaml_scalar(date_str, "updated_date")
    evidence_map = {str(item["id"]): item for item in (evidence.get("entries") or [])}
    snapshots = list(facts.get("snapshots") or [])
    passed_count = sum(1 for item in snapshots if item.get("status") == "PASS")
    live_rows = _render_live_code_rows(facts.get("live_code") or {})
    live_block = (
        ["| 검증 항목 | 현행 정본 값 |", "| :--- | :--- |", *live_rows, ""]
        if live_rows
        else ["*(선언된 `live_code` 항목 없음)*", ""]
    )
    snapshot_block = _build_snapshot_section(snapshots, evidence_map)
    lines = [
        "---",
        "title: docsync-verification",
        f"description: '{safe_repo} 표준 기계 실측 검증 및 문서일치 리포트 (docsync v1)'",
        "authors: [coralstay, ai-antigravity]",
        f"license: {safe_license}",
        "status: draft",
        f"created_date: '{safe_date}'",
        f"updated_date: '{safe_date}'",
        "---",
        "",
        f"# 표준 기계 실측 검증 리포트 (`{escape_markdown_cell(safe_repo)}`)",
        "",
        "<!-- [왜] 수작업 문서 전사로 인한 수치·버전 드리프트를 차단하고 모든 저장소에 동일한 문서 포맷을 적용한다. -->",
        "<!-- [동작] docsync가 live_code 매니페스트와 오프라인 원시 산출물만 재파싱해 facts.v1.json에서 결정론적으로 생성한다. -->",
        "<!-- [확인] docsync check --strict 실행 시 원시 파일 SHA-256·재파싱 수치·본문 1:1 일치를 검증한다. -->",
        "<!-- [한계] 무거운 빌드 스냅샷은 비동기 갱신되며, 전환 이전 구 포맷 문서는 .legacy/에 읽기 전용으로 보존한다. -->",
        "",
        "## 1. 요약 카드",
        "",
        "| 항목 | 값 |",
        "| :--- | :--- |",
        f"| **대상 저장소** | `{escape_markdown_cell(safe_repo)}` |",
        f"| **종합 판정** | **`{facts.get('overall_status', 'PASS')}`** (`{passed_count}/{len(snapshots)}` 스냅샷 통과) |",
        f"| **단일 사실 원장 (`facts.v1.json`)** | `{escape_markdown_cell(manifest.facts_output)}` (`SHA-256` `{str(evidence.get('facts_sha256', ''))[:16]}...`) |",
        f"| **증거 매니페스트 (`evidence.v1.json`)** | `{escape_markdown_cell(manifest.evidence_output)}` |",
        f"| **구 포맷 아카이브 (`.legacy`)** | `{escape_markdown_cell(manifest.legacy_dir)}` |",
        "",
        "## 2. 실시간 코드 · 매니페스트 사실 (`live_code` · 풀 리퀘스트 즉시 검증)",
        "",
        *live_block,
        "## 3. 기계 실측 스냅샷 (`snapshot_report` · 원시 파일 재파싱 봉인)",
        "",
        *snapshot_block,
        "## 4. 재현 및 무결성 검증 명령",
        "",
        "```bash",
        "docsync check --strict .",
        "```",
        "",
    ]
    return "\n".join(lines)


def write_or_check_verification_doc(
    repo_root: Path,
    manifest: DocsyncManifest,
    facts: dict[str, Any],
    evidence: dict[str, Any],
    *,
    check_only: bool = False,
) -> list[Finding]:
    """Write or body-compare the canonical VERIFICATION.md document."""
    rendered = render_verification_markdown(manifest, facts, evidence)
    leaks = find_egress_leaks(rendered, manifest.verification_doc)
    if leaks:
        return leaks
    if check_only:
        try:
            existing = safe_read_text(repo_root, manifest.verification_doc)
        except FileNotFoundError:
            return [Finding("VERIFICATION_DOC_MISSING", "ERROR", manifest.verification_doc, 1, "Missing")]
        _, existing_body, _ = split_frontmatter(existing)
        _, expected_body, _ = split_frontmatter(rendered)
        if existing_body != expected_body:
            return [
                Finding(
                    "VERIFICATION_DOC_DRIFT",
                    "ERROR",
                    manifest.verification_doc,
                    1,
                    "VERIFICATION.md body does not match facts.v1.json",
                )
            ]
        return []
    atomic_write_text(repo_root, manifest.verification_doc, rendered)
    return []
