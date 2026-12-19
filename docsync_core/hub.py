# ---
# title: docsync_core-hub
# description: 제로 트러스트 다중 저장소 통합 검증 허브 수집기(git show 읽기·엄격 타입 검증·타임스탬프 없는 의미적 diff)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 기존 build_verification_hub.py는 하위 저장소 원시 XML을 경로 검증 없이 복사해 원격 코드 실행·
#   심볼릭 링크 유출 위험이 있었고, generated_at_utc 덮어쓰기로 매 실행마다 불필요한 diff를 만들었다.
# [동작] 하위 저장소의 facts.v1.json만 안전한 읽기(git show HEAD 또는 safe_load_json)로 수집하고
#   엄격 타입·열거형 검증 후 이스케이프된 HUB.md와 타임스탬프 없는 hub-summary.v1.json을 생성한다.
# [확인] tests/test_tech_stack_and_hub.py에서 스푸핑·마크다운 인젝션·의미적 동일성을 검증한다.
# [한계] 하위 저장소가 facts.v1.json을 아직 도입하지 않은 경우 명시적 누락 오류를 반환한다.

"""Zero-trust cross-repository verification hub aggregator."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from docsync_core import SCHEMA_VERSION
from docsync_core.io_guard import (
    SecurityGuardError,
    atomic_write_text,
    canonical_json_text,
    is_blocked_relative_path,
    safe_load_json,
    safe_load_json_text,
    safe_read_text,
    sha256_bytes,
)
from docsync_core.markdown_slots import split_frontmatter
from docsync_core.models import DocsyncManifest, Finding, HubSourceSpec
from docsync_core.redaction import (
    escape_markdown_cell,
    find_egress_leaks,
    validate_single_line_yaml_scalar,
)
from docsync_core.reports_render import format_snapshot_summary

VALID_STATUSES = frozenset({"PASS", "WARN", "FAIL", "SKIP"})


def _read_downstream_facts(
    workspace_root: Path, source: HubSourceSpec, *, use_git_show: bool
) -> dict[str, Any]:
    if is_blocked_relative_path(source.facts_relpath):
        raise SecurityGuardError(f"Blocked facts path in hub source: {source.facts_relpath}")
    target_dir = (workspace_root / (source.local_relpath or source.slug)).resolve()
    if not target_dir.is_dir():
        raise FileNotFoundError(f"Hub source repository directory not found: {target_dir.name}")
    if use_git_show and (target_dir / ".git").exists():
        result = subprocess.run(
            ["git", "-C", str(target_dir), "show", f"HEAD:{source.facts_relpath}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            parsed = safe_load_json_text(result.stdout)
            return _validate_downstream_facts(parsed, source)
    parsed = safe_load_json(target_dir, source.facts_relpath)
    return _validate_downstream_facts(parsed, source)


def _validate_downstream_snapshot(item: Any, slug: str) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise SecurityGuardError(f"Invalid snapshot object in {slug}")
    status = str(item.get("status") or "")
    if status not in VALID_STATUSES:
        raise SecurityGuardError(f"Invalid snapshot status in {slug}: {status}")
    metrics = item.get("metrics")
    if not isinstance(metrics, dict):
        raise SecurityGuardError(f"Invalid snapshot metrics in {slug}")
    return {
        "id": str(item.get("id") or ""),
        "kind": str(item.get("kind") or ""),
        "title": str(item.get("title") or ""),
        "status": status,
        "metrics": metrics,
    }


def _validate_downstream_facts(payload: Any, source: HubSourceSpec) -> dict[str, Any]:
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise SecurityGuardError(f"Invalid downstream facts envelope: {source.slug}")
    if payload.get("repository") != source.repository:
        raise SecurityGuardError(
            f"Downstream repository mismatch: expected {source.repository}, got {payload.get('repository')}"
        )
    overall = str(payload.get("overall_status") or "")
    if overall not in {"PASS", "WARN", "FAIL"}:
        raise SecurityGuardError(f"Invalid downstream overall_status: {overall}")
    snapshots = payload.get("snapshots")
    if not isinstance(snapshots, list):
        raise SecurityGuardError(f"Downstream snapshots must be a list: {source.slug}")
    clean_snapshots = [_validate_downstream_snapshot(item, source.slug) for item in snapshots]
    live_code = payload.get("live_code")
    sorted_snapshots = sorted(clean_snapshots, key=lambda entry: entry["id"])
    passed_count = sum(1 for item in sorted_snapshots if item.get("status") == "PASS")
    return {
        "slug": source.slug,
        "repository": source.repository,
        "license": str(payload.get("license") or "UNLICENSED"),
        "overall_status": overall,
        "live_code": live_code if isinstance(live_code, dict) else {},
        "snapshot_count": len(sorted_snapshots),
        "passed_snapshots": passed_count,
        "snapshots": sorted_snapshots,
    }


def build_hub_summary(
    workspace_root: Path,
    manifest: DocsyncManifest,
    *,
    use_git_show: bool = False,
) -> dict[str, Any]:
    """Build deterministic zero-trust hub summary without wall-clock timestamps."""
    repos: list[dict[str, Any]] = []
    for source in sorted(manifest.hub_sources, key=lambda item: item.slug):
        repo_facts = _read_downstream_facts(workspace_root, source, use_git_show=use_git_show)
        facts_digest = sha256_bytes(canonical_json_text(repo_facts).encode("utf-8"))
        repo_facts["facts_sha256"] = facts_digest
        repos.append(repo_facts)
    statuses = {item["overall_status"] for item in repos}
    overall = "FAIL" if "FAIL" in statuses else ("WARN" if "WARN" in statuses else "PASS")
    total_snapshots = sum(int(item.get("snapshot_count", 0)) for item in repos)
    passed_snapshots = sum(int(item.get("passed_snapshots", 0)) for item in repos)
    return {
        "schema_version": SCHEMA_VERSION,
        "hub_repository": manifest.repository,
        "overall_status": overall,
        "repository_count": len(repos),
        "total_snapshots": total_snapshots,
        "passed_snapshots": passed_snapshots,
        "repositories": repos,
    }


def render_hub_markdown(
    manifest: DocsyncManifest, hub_summary: dict[str, Any], *, date_str: str = "2026-12-19"
) -> str:
    """Render escaped unified HUB.md from validated zero-trust hub_summary."""
    safe_license = validate_single_line_yaml_scalar(manifest.repo_license, "license")
    safe_date = validate_single_line_yaml_scalar(date_str, "updated_date")
    repos = hub_summary.get("repositories") or []
    lines = [
        "---",
        "title: docsync-verification-hub",
        "description: '다중 저장소 facts.v1.json 제로 트러스트 통합 검증 허브 (docsync v1)'",
        "authors: [coralstay, ai-antigravity]",
        f"license: {safe_license}",
        "status: draft",
        f"created_date: '{safe_date}'",
        f"updated_date: '{safe_date}'",
        "---",
        "",
        "# 통합 기계 실측 검증 허브 (`docsync v1`)",
        "",
        "<!-- [왜] 여러 저장소에 분산된 facts.v1.json을 제로 트러스트 검증 후 한 문서에 집계한다. -->",
        "<!-- [동작] 각 저장소 facts.v1.json의 스키마·열거형을 검증하고 마크다운 이스케이프를 적용해 렌더링한다. -->",
        "<!-- [확인] docsync hub --check --strict 실행으로 의미적 일치와 유출 0건을 검증한다. -->",
        "<!-- [한계] 하위 저장소 원시 XML을 허브에 중복 복사하지 않고 facts.v1.json 해시와 링크로 참조한다. -->",
        "",
        f"- **종합 판정**: **`{hub_summary.get('overall_status', 'PASS')}`** (`{len(repos)}`개 저장소 집계)",
        "",
        "## 1. 저장소별 종합 현황",
        "",
        "| 저장소 | 라이선스 | 판정 | 스냅샷 통과 | `facts.v1.json` 해시 |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]
    for repo in repos:
        snaps = repo.get("snapshots") or []
        passed = sum(1 for item in snaps if item.get("status") == "PASS")
        slug = escape_markdown_cell(str(repo["slug"]))
        lic = escape_markdown_cell(str(repo["license"]))
        digest = str(repo.get("facts_sha256", ""))[:16]
        lines.append(f"| **{slug}** | `{lic}` | `{repo['overall_status']}` | `{passed}/{len(snaps)}` | `{digest}...` |")
    for index, repo in enumerate(repos, start=2):
        slug = escape_markdown_cell(str(repo["slug"]))
        snaps = repo.get("snapshots") or []
        lines.extend(["", f"## {index}. `{slug}` 상세 스냅샷", ""])
        if not snaps:
            lines.append("- *(원시 스냅샷 수집기 없음 — 실시간 코드·매니페스트 검증 모드)*")
            continue
        lines.extend(
            [
                "| 검증 항목 | 판정 | 기계 추출 수치 |",
                "| :--- | :---: | :--- |",
            ]
        )
        for snap in snaps:
            title = escape_markdown_cell(str(snap.get("title") or snap.get("id")))
            summary = escape_markdown_cell(
                format_snapshot_summary(str(snap.get("kind", "")), snap.get("metrics") or {})
            )
            lines.append(f"| **{title}** | `{snap['status']}` | {summary} |")
    lines.append("")
    return "\n".join(lines)


def sync_or_check_hub(
    repo_root: Path,
    workspace_root: Path,
    manifest: DocsyncManifest,
    *,
    check_only: bool = False,
    use_git_show: bool = False,
) -> tuple[dict[str, Any], list[Finding]]:
    """Build and write (or semantically verify) hub-summary.v1.json and HUB.md."""
    if not manifest.hub_sources:
        return {}, []
    summary = build_hub_summary(workspace_root, manifest, use_git_show=use_git_show)
    summary_text = canonical_json_text(summary)
    hub_md = render_hub_markdown(manifest, summary)
    leaks = find_egress_leaks(summary_text, manifest.hub_summary_output)
    leaks.extend(find_egress_leaks(hub_md, manifest.hub_output_doc))
    if leaks:
        return summary, leaks
    if check_only:
        findings: list[Finding] = []
        try:
            existing_summary = safe_load_json(repo_root, manifest.hub_summary_output)
            existing_md = safe_read_text(repo_root, manifest.hub_output_doc)
        except (FileNotFoundError, ValueError) as error:
            return summary, [Finding("HUB_MISSING", "ERROR", manifest.hub_output_doc, 1, str(error))]
        if existing_summary != summary:
            findings.append(
                Finding("HUB_SUMMARY_DRIFT", "ERROR", manifest.hub_summary_output, 1, "Hub JSON drift")
            )
        _, existing_body, _ = split_frontmatter(existing_md)
        _, expected_body, _ = split_frontmatter(hub_md)
        if existing_body != expected_body:
            findings.append(
                Finding("HUB_DOC_DRIFT", "ERROR", manifest.hub_output_doc, 1, "HUB.md body drift")
            )
        return summary, findings
    atomic_write_text(repo_root, manifest.hub_summary_output, summary_text)
    atomic_write_text(repo_root, manifest.hub_output_doc, hub_md)
    return summary, []


def verify_committed_hub(
    repo_root: Path, manifest: DocsyncManifest
) -> tuple[dict[str, Any], list[Finding]]:
    """Verify committed hub-summary.v1.json and HUB.md offline without downstream clones."""
    findings: list[Finding] = []
    try:
        summary = safe_load_json(repo_root, manifest.hub_summary_output)
        existing_md = safe_read_text(repo_root, manifest.hub_output_doc)
    except (FileNotFoundError, ValueError) as error:
        return {}, [Finding("HUB_MISSING", "ERROR", manifest.hub_output_doc, 1, str(error))]
    if not isinstance(summary, dict) or summary.get("schema_version") != SCHEMA_VERSION:
        return {}, [
            Finding("HUB_INVALID_SCHEMA", "ERROR", manifest.hub_summary_output, 1, "Invalid hub JSON")
        ]
    expected_md = render_hub_markdown(manifest, summary)
    findings.extend(find_egress_leaks(canonical_json_text(summary), manifest.hub_summary_output))
    findings.extend(find_egress_leaks(existing_md, manifest.hub_output_doc))
    _, existing_body, _ = split_frontmatter(existing_md)
    _, expected_body, _ = split_frontmatter(expected_md)
    if existing_body != expected_body:
        findings.append(
            Finding("HUB_DOC_DRIFT", "ERROR", manifest.hub_output_doc, 1, "HUB.md body drift")
        )
    return summary, findings
