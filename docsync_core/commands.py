# ---
# title: docsync_core-commands
# description: docsync 하위 명령 실행 오케스트레이터(status·sync·check·lint·scaffold·badges·hub·archive-legacy·schema)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-28'
# ---
# [왜] CLI 인자 파서(cli.py)와 각 하위 명령의 도메인 조율 로직을 분리해 팬아웃(arch-fitness FF-06)과
#   함수 복잡도를 낮게 유지하고 각 명령의 판정(PASS/WARN/FAIL)을 일관되게 산출한다.
# [동작] 매니페스트 로드 후 원시 수집·렌더링·슬롯·배지·README/문서 매트릭스 검증·스캐폴딩·허브·
#   레거시 아카이브를 오프라인 결정론적으로 실행하고 (verdict, summary, items, exit_code)를 반환한다.
# [확인] tests/test_cli_contract.py 및 전체 통합 테스트 스위트로 검증한다.
# [한계] 원격 네트워크 호출은 수행하지 않으며 오프라인 파일·원시 증거·매니페스트만 처리한다.

"""Subcommand handlers for docsync CLI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from docsync_core.facts import (
    build_facts_and_evidence,
    render_template_from_facts,
    verify_facts_integrity,
    write_facts_and_evidence,
)
from docsync_core.hub import sync_or_check_hub, verify_committed_hub
from docsync_core.io_guard import atomic_write_text, safe_load_json, safe_read_text
from docsync_core.legacy import archive_legacy_docs
from docsync_core.manifest import detect_repo_license, load_manifest
from docsync_core.markdown_slots import apply_slots_to_text, check_slots_drift
from docsync_core.models import DocsyncManifest, Finding
from docsync_core.number_audit import audit_repository_numbers
from docsync_core.readme_format import lint_repository_format, scaffold_repository_docs
from docsync_core.reports_render import write_or_check_verification_doc
from docsync_core.svg_badge import render_svg_badge
from docsync_core.tech_stack import sync_or_check_tech_stack

CommandOutcome = tuple[str, dict[str, Any], list[dict[str, Any]], int]


def _verdict_from_findings(findings: list[Finding], *, strict: bool) -> tuple[str, int]:
    errors = sum(1 for item in findings if item.severity == "ERROR")
    warnings = sum(1 for item in findings if item.severity == "WARN")
    if errors > 0 or (strict and warnings > 0):
        return "FAIL", 1
    if warnings > 0:
        return "WARN", 0
    return "PASS", 0


def _sync_or_check_badges(
    repo_root: Path,
    manifest: DocsyncManifest,
    facts: dict[str, Any],
    *,
    check_only: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    for badge in manifest.badges:
        try:
            rendered_value = render_template_from_facts(badge.value_template, facts)
            svg_text = render_svg_badge(
                badge.label,
                rendered_value,
                color=badge.color,
                label_color=badge.label_color,
            )
        except (KeyError, ValueError) as error:
            findings.append(Finding("BADGE_RENDER_ERROR", "ERROR", badge.output, 1, str(error)))
            continue
        if check_only:
            try:
                existing = safe_read_text(repo_root, badge.output)
            except FileNotFoundError:
                findings.append(Finding("BADGE_MISSING", "ERROR", badge.output, 1, "Missing SVG"))
                continue
            if existing != svg_text:
                findings.append(Finding("BADGE_DRIFT", "ERROR", badge.output, 1, "SVG out of sync"))
        else:
            atomic_write_text(repo_root, badge.output, svg_text)
    return findings


def _sync_or_check_slots(
    repo_root: Path,
    manifest: DocsyncManifest,
    facts: dict[str, Any],
    *,
    check_only: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    for slot_file in manifest.slots:
        try:
            current_text = safe_read_text(repo_root, slot_file.file_path)
        except FileNotFoundError:
            findings.append(Finding("SLOT_FILE_MISSING", "ERROR", slot_file.file_path, 1, "Missing"))
            continue
        if check_only:
            findings.extend(
                check_slots_drift(current_text, slot_file.bindings, facts, slot_file.file_path)
            )
        else:
            synced_text, slot_findings = apply_slots_to_text(
                current_text, slot_file.bindings, facts, slot_file.file_path
            )
            findings.extend(slot_findings)
            if not slot_findings and synced_text != current_text:
                atomic_write_text(repo_root, slot_file.file_path, synced_text)
    return findings


def run_status(repo_root: Path) -> CommandOutcome:
    """Inspect repository docsync readiness in read-only mode."""
    manifest_file = repo_root / ".docsync.json"
    repo_license = detect_repo_license(repo_root)
    has_manifest = manifest_file.is_file()
    summary: dict[str, Any] = {
        "repo_name": repo_root.name,
        "license": repo_license,
        "manifest_present": has_manifest,
    }
    items: list[dict[str, Any]] = []
    if has_manifest:
        manifest = load_manifest(repo_root)
        summary["schema_version"] = manifest.schema_version
        summary["repository"] = manifest.repository
        summary["mode"] = manifest.mode
        summary["project_type"] = manifest.project_type
        summary["documents"] = len(manifest.documents)
        summary["collectors"] = len(manifest.raw_collectors)
        summary["slot_files"] = len(manifest.slots)
        summary["badges"] = len(manifest.badges)
        facts_exists = (repo_root / manifest.facts_output).is_file()
        legacy_exists = (repo_root / manifest.legacy_dir).is_dir()
        items.append({"name": "facts", "path": manifest.facts_output, "present": facts_exists})
        items.append({"name": "legacy", "path": manifest.legacy_dir, "present": legacy_exists})
    else:
        items.append({"name": "manifest", "path": ".docsync.json", "present": False})
    return "PASS", summary, items, 0


def run_sync(
    repo_root: Path, *, observed_commit_sha: str = "", observed_date: str = ""
) -> CommandOutcome:
    """Run full offline docsync generation pipeline for a repository."""
    manifest = load_manifest(repo_root)
    if manifest.mode == "hub":
        finding = Finding(
            "HUB_USE_HUB_COMMAND",
            "ERROR",
            ".docsync.json",
            1,
            "mode='hub' requires 'docsync hub <path> --workspace-root <dir>' instead of 'sync'",
        )
        return "FAIL", {"repository": manifest.repository, "findings": 1}, [finding.to_dict()], 1
    facts, evidence = build_facts_and_evidence(
        repo_root,
        manifest,
        observed_commit_sha=observed_commit_sha,
        observed_date=observed_date,
    )
    write_facts_and_evidence(repo_root, manifest, facts, evidence)
    findings: list[Finding] = []
    if manifest.raw_collectors or manifest.documents.get("verification") == manifest.verification_doc:
        findings.extend(
            write_or_check_verification_doc(repo_root, manifest, facts, evidence, check_only=False)
        )
    findings.extend(sync_or_check_tech_stack(repo_root, manifest, check_only=False))
    findings.extend(_sync_or_check_slots(repo_root, manifest, facts, check_only=False))
    findings.extend(_sync_or_check_badges(repo_root, manifest, facts, check_only=False))
    findings.extend(lint_repository_format(repo_root, manifest))
    verdict, exit_code = _verdict_from_findings(findings, strict=True)
    summary = {
        "repository": manifest.repository,
        "facts_output": manifest.facts_output,
        "snapshots": len(facts.get("snapshots") or []),
        "findings": len(findings),
    }
    return verdict, summary, [item.to_dict() for item in findings], exit_code


def _run_hub_offline_check(
    repo_root: Path, manifest: DocsyncManifest, *, strict: bool
) -> CommandOutcome:
    hub_summary, findings = verify_committed_hub(repo_root, manifest)
    if hub_summary:
        findings.extend(_sync_or_check_slots(repo_root, manifest, hub_summary, check_only=True))
        findings.extend(_sync_or_check_badges(repo_root, manifest, hub_summary, check_only=True))
        findings.extend(lint_repository_format(repo_root, manifest))
    verdict, exit_code = _verdict_from_findings(findings, strict=strict)
    summary = {"repository": manifest.repository, "findings": len(findings), "strict": strict}
    return verdict, summary, [item.to_dict() for item in findings], exit_code


def run_check(repo_root: Path, *, strict: bool = False) -> CommandOutcome:
    """Run offline integrity, re-parse, slot, badge, document-matrix, and README format checks."""
    manifest = load_manifest(repo_root)
    if manifest.mode == "hub":
        return _run_hub_offline_check(repo_root, manifest, strict=strict)
    findings = verify_facts_integrity(repo_root, manifest)
    try:
        facts = safe_load_json(repo_root, manifest.facts_output)
        evidence = safe_load_json(repo_root, manifest.evidence_output)
    except (FileNotFoundError, ValueError):
        verdict, exit_code = _verdict_from_findings(findings, strict=strict)
        return verdict, {"repository": manifest.repository, "findings": len(findings)}, [
            item.to_dict() for item in findings
        ], exit_code
    if manifest.raw_collectors or manifest.documents.get("verification") == manifest.verification_doc:
        findings.extend(
            write_or_check_verification_doc(repo_root, manifest, facts, evidence, check_only=True)
        )
    findings.extend(sync_or_check_tech_stack(repo_root, manifest, check_only=True))
    findings.extend(_sync_or_check_slots(repo_root, manifest, facts, check_only=True))
    findings.extend(_sync_or_check_badges(repo_root, manifest, facts, check_only=True))
    findings.extend(lint_repository_format(repo_root, manifest))
    verdict, exit_code = _verdict_from_findings(findings, strict=strict)
    summary = {
        "repository": manifest.repository,
        "findings": len(findings),
        "strict": strict,
    }
    return verdict, summary, [item.to_dict() for item in findings], exit_code


def run_lint(repo_root: Path, *, strict: bool = False) -> CommandOutcome:
    """Run deterministic README format, relative-link, table, and document-matrix linting."""
    manifest = load_manifest(repo_root)
    findings = lint_repository_format(repo_root, manifest)
    verdict, exit_code = _verdict_from_findings(findings, strict=strict)
    return (
        verdict,
        {"repository": manifest.repository, "findings": len(findings)},
        [item.to_dict() for item in findings],
        exit_code,
    )


def run_scaffold(repo_root: Path, *, write_missing: bool = False) -> CommandOutcome:
    """Propose canonical README 5-part skeleton and optionally create missing doc stubs."""
    manifest = load_manifest(repo_root)
    skeleton, doc_items = scaffold_repository_docs(repo_root, manifest, write_missing=write_missing)
    created_count = sum(1 for item in doc_items if item.get("created"))
    missing_count = sum(1 for item in doc_items if not item.get("exists"))
    summary = {
        "repository": manifest.repository,
        "project_type": manifest.project_type,
        "write_missing": write_missing,
        "created_stubs": created_count,
        "missing_docs": missing_count,
        "readme_skeleton": skeleton,
    }
    return "PASS", summary, doc_items, 0


def run_badges(repo_root: Path, *, check_only: bool = False) -> CommandOutcome:
    """Generate or verify offline deterministic SVG badges."""
    manifest = load_manifest(repo_root)
    source_json = manifest.hub_summary_output if manifest.mode == "hub" else manifest.facts_output
    facts = safe_load_json(repo_root, source_json)
    findings = _sync_or_check_badges(repo_root, manifest, facts, check_only=check_only)
    verdict, exit_code = _verdict_from_findings(findings, strict=True)
    return (
        verdict,
        {"repository": manifest.repository, "badges": len(manifest.badges), "findings": len(findings)},
        [item.to_dict() for item in findings],
        exit_code,
    )


def run_hub(
    repo_root: Path,
    workspace_root: Path,
    *,
    check_only: bool = False,
    use_git_show: bool = False,
) -> CommandOutcome:
    """Aggregate or verify cross-repository zero-trust verification hub."""
    manifest = load_manifest(repo_root)
    summary_data, findings = sync_or_check_hub(
        repo_root,
        workspace_root,
        manifest,
        check_only=check_only,
        use_git_show=use_git_show,
    )
    if summary_data and manifest.slots:
        findings.extend(_sync_or_check_slots(repo_root, manifest, summary_data, check_only=check_only))
    if summary_data and manifest.badges:
        findings.extend(_sync_or_check_badges(repo_root, manifest, summary_data, check_only=check_only))
    verdict, exit_code = _verdict_from_findings(findings, strict=True)
    return (
        verdict,
        {
            "repository": manifest.repository,
            "sources": len(manifest.hub_sources),
            "findings": len(findings),
        },
        [item.to_dict() for item in findings],
        exit_code,
    )


def run_archive_legacy(
    repo_root: Path, *, move: bool = False, force: bool = False, dry_run: bool = False
) -> CommandOutcome:
    """Archive pre-docsync legacy documents under manifest.legacy_dir."""
    manifest = load_manifest(repo_root)
    records = archive_legacy_docs(repo_root, manifest, move=move, force=force, dry_run=dry_run)
    return (
        "PASS",
        {"repository": manifest.repository, "legacy_dir": manifest.legacy_dir, "count": len(records)},
        records,
        0,
    )


def run_audit_numbers(
    repo_root: Path, *, explicit_files: tuple[str, ...] = (), strict: bool = False
) -> CommandOutcome:
    """Audit Markdown files for untracked numeric measurement claims outside slots."""
    manifest = load_manifest(repo_root) if (repo_root / ".docsync.json").is_file() else None
    findings, stats = audit_repository_numbers(repo_root, manifest, explicit_files=explicit_files)
    verdict, exit_code = _verdict_from_findings(findings, strict=strict)
    summary = {
        "repository": manifest.repository if manifest is not None else repo_root.name,
        "strict": strict,
        **stats,
    }
    return verdict, summary, [item.to_dict() for item in findings], exit_code


def run_schema(package_root: Path) -> CommandOutcome:
    """List bundled JSON Schema 2020-12 files inside docsync."""
    schema_dir = package_root / "schemas"
    items = [
        {"name": path.name, "path": f"schemas/{path.name}"}
        for path in sorted(schema_dir.glob("*.json"))
        if path.is_file()
    ]
    return "PASS", {"schema_count": len(items)}, items, 0
