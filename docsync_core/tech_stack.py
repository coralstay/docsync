# ---
# title: docsync_core-tech-stack
# description: 기술 스택 단일 정본(catalog.json) 오프라인 검증·표준 마크다운 생성 및 매니페스트 역방향 커버리지 검사기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] settlebook(843줄)과 media-orchestrator(510줄)에 이원화되어 드리프트가 발생했고
#   domain.filename 경로 탈출(../) 취약점이 있던 기술 스택 문서 생성기를 단일 오프라인 모듈로 통합한다.
# [동작] catalog.json을 검증(이동 브랜치 차단·로컬 파일 실존·단일 파일명 안전성·매니페스트 역커버리지)하고
#   대상 저장소 LICENSE를 승계한 통일 포맷 마크다운을 결정론적으로 생성·검증한다.
# [확인] tests/test_tech_stack_and_hub.py에서 경로 탈출 차단·역커버리지·바이트 일치를 검증한다.
# [한계] 오프라인 결정론을 위해 외부 HTTP 200 링크 프로브는 수행하지 않으며 구조·고정 퍼머링크만 검증한다.

"""Unified offline tech-stack catalog validator and deterministic Markdown renderer."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from docsync_core.io_guard import (
    SecurityGuardError,
    atomic_write_text,
    is_safe_single_filename,
    resolve_under_root,
    safe_load_json,
    safe_read_text,
)
from docsync_core.markdown_slots import split_frontmatter
from docsync_core.models import DocsyncManifest, Finding
from docsync_core.redaction import escape_markdown_cell, validate_single_line_yaml_scalar

FORBIDDEN_MOVING_REFS = frozenset(
    {"main", "master", "head", "develop", "trunk", "latest", "canary", "next", "stable", "nightly"}
)
MOVING_REF_RE = re.compile(r"^(?:release|branch|maint|hotfix|feature|dev)[/_-]|(?:\.x|-x)$|^v?\d+$", re.I)
GITHUB_BLOB_RE = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/blob/(?P<ref>[^/]+)/(?P<path>[^#]+)"
)
ACTION_USE_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")
GRADLE_COORD_RE = re.compile(r"""["']([a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+)(?::[^"']*)?["']""")
TF_PROVIDER_RE = re.compile(r'source\s*=\s*"([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)"')


def _is_moving_ref(ref_name: str) -> bool:
    lowered = ref_name.strip().lower()
    return lowered in FORBIDDEN_MOVING_REFS or bool(MOVING_REF_RE.match(lowered))


def _validate_domains(catalog: dict[str, Any], catalog_path: str) -> list[Finding]:
    findings: list[Finding] = []
    domains = catalog.get("domains") or []
    seen_ids: set[str] = set()
    for domain in domains:
        domain_id = str(domain.get("id") or "")
        filename = str(domain.get("filename") or "")
        if not domain_id or domain_id in seen_ids:
            findings.append(Finding("TECH_DUP_DOMAIN", "ERROR", catalog_path, 1, domain_id))
        seen_ids.add(domain_id)
        if not is_safe_single_filename(filename) or not filename.endswith(".md") or filename == "README.md":
            findings.append(
                Finding(
                    "TECH_UNSAFE_FILENAME",
                    "ERROR",
                    catalog_path,
                    1,
                    f"Unsafe or invalid domain filename rejected: {filename}",
                )
            )
    return findings


def _validate_used_in_paths(
    repo_root: Path, tech_id: str, used_in: list[Any], catalog_path: str
) -> list[Finding]:
    findings: list[Finding] = []
    for used_path in used_in:
        rel = str(used_path).split(":", 1)[0].rstrip("/")
        try:
            resolved = resolve_under_root(repo_root, rel)
            if not resolved.exists():
                findings.append(
                    Finding("TECH_MISSING_USED_IN", "ERROR", catalog_path, 1, f"{tech_id}: {rel}")
                )
        except SecurityGuardError as error:
            findings.append(Finding("TECH_UNSAFE_USED_IN", "ERROR", catalog_path, 1, str(error)))
    return findings


def _validate_oss_code_urls(tech_id: str, code_refs: list[Any], catalog_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for code_ref in code_refs:
        url = str(code_ref.get("url") or "")
        match = GITHUB_BLOB_RE.match(url)
        if match and _is_moving_ref(match.group("ref")):
            findings.append(
                Finding("TECH_MOVING_BLOB_URL", "ERROR", catalog_path, 1, f"{tech_id}: {url}")
            )
    return findings


def _validate_technology_entry(
    repo_root: Path, entry: dict[str, Any], valid_domains: set[str], catalog_path: str
) -> list[Finding]:
    findings: list[Finding] = []
    tech_id = str(entry.get("id") or "unknown")
    domain_id = str(entry.get("domain") or "")
    if domain_id not in valid_domains:
        findings.append(Finding("TECH_UNKNOWN_DOMAIN", "ERROR", catalog_path, 1, f"{tech_id}: {domain_id}"))
    oss_ref = str(entry.get("oss_ref") or "")
    if oss_ref and _is_moving_ref(oss_ref):
        findings.append(Finding("TECH_MOVING_REF", "ERROR", catalog_path, 1, f"{tech_id}: {oss_ref}"))
    findings.extend(_validate_used_in_paths(repo_root, tech_id, entry.get("used_in") or [], catalog_path))
    findings.extend(_validate_oss_code_urls(tech_id, entry.get("oss_code") or [], catalog_path))
    return findings


def _scan_workflow_file_actions(repo_root: Path, file_path: Path) -> set[str]:
    rel = str(file_path.relative_to(repo_root.resolve()))
    discovered: set[str] = set()
    for line in safe_read_text(repo_root, rel).splitlines():
        match = ACTION_USE_RE.match(line)
        if match:
            discovered.add(match.group(1))
    return discovered


def _collect_workflow_actions(repo_root: Path, workflow_paths: list[str]) -> set[str]:
    discovered: set[str] = set()
    for rel_path in workflow_paths:
        target = resolve_under_root(repo_root, rel_path)
        candidates = sorted(target.glob("*.yml")) if target.is_dir() else [target]
        for file_path in candidates:
            discovered.update(_scan_workflow_file_actions(repo_root, file_path))
    return discovered


def _collect_covered_actions(catalog: dict[str, Any]) -> set[str]:
    covered: set[str] = set()
    for entry in catalog.get("technologies") or []:
        covered.update(str(item) for item in (entry.get("manifest_actions") or []))
    return covered


def _validate_manifest_coverage(
    repo_root: Path, catalog: dict[str, Any], catalog_path: str
) -> list[Finding]:
    coverage = catalog.get("manifest_coverage")
    if not isinstance(coverage, dict):
        return []
    sources = coverage.get("sources") or {}
    action_paths = [str(item) for item in (sources.get("actions") or [])]
    if not action_paths:
        return []
    covered_actions = _collect_covered_actions(catalog)
    excluded = {str(item) for item in (coverage.get("excluded_actions") or [])}
    discovered = _collect_workflow_actions(repo_root, action_paths)
    return [
        Finding("TECH_UNCOVERED_ACTION", "ERROR", catalog_path, 1, f"Uncovered action: {item}")
        for item in sorted(discovered - covered_actions - excluded)
    ]


def validate_tech_stack_catalog(repo_root: Path, catalog_path: str) -> tuple[dict[str, Any], list[Finding]]:
    """Validate a tech-stack catalog.json offline without following symlinks."""
    catalog = safe_load_json(repo_root, catalog_path)
    if not isinstance(catalog, dict):
        raise SecurityGuardError("Tech-stack catalog must be a JSON object")
    findings = _validate_domains(catalog, catalog_path)
    valid_domains = {str(item.get("id")) for item in (catalog.get("domains") or [])}
    for entry in catalog.get("technologies") or []:
        if isinstance(entry, dict):
            findings.extend(_validate_technology_entry(repo_root, entry, valid_domains, catalog_path))
    findings.extend(_validate_manifest_coverage(repo_root, catalog, catalog_path))
    return catalog, findings


def _render_frontmatter(title: str, description: str, repo_license: str, date_str: str) -> str:
    safe_title = validate_single_line_yaml_scalar(title, "title")
    safe_desc = validate_single_line_yaml_scalar(description, "description")
    safe_license = validate_single_line_yaml_scalar(repo_license, "license")
    safe_date = validate_single_line_yaml_scalar(date_str, "updated_date")
    return "\n".join(
        [
            "---",
            f"title: {safe_title}",
            f"description: '{safe_desc}'",
            "authors: [coralstay, ai-antigravity]",
            f"license: {safe_license}",
            "status: draft",
            f"created_date: '{safe_date}'",
            f"updated_date: '{safe_date}'",
            "---",
            "",
        ]
    )


def render_tech_stack_files(
    catalog: dict[str, Any], repo_license: str
) -> dict[str, str]:
    """Deterministically render README.md and per-domain tech-stack Markdown files."""
    repo_name = str(catalog.get("repo") or "repository")
    updated = str(catalog.get("updated_date") or "2026-12-19")
    domains = list(catalog.get("domains") or [])
    technologies = list(catalog.get("technologies") or [])
    by_domain: dict[str, list[dict[str, Any]]] = {str(item["id"]): [] for item in domains}
    for entry in technologies:
        dom = str(entry.get("domain") or "")
        if dom in by_domain:
            by_domain[dom].append(entry)
    rendered: dict[str, str] = {}
    index_lines = [
        _render_frontmatter(
            "tech-stack-index",
            f"{repo_name} 기술 스택·공식 문서·오픈소스 퍼머링크 표준 색인 (docsync)",
            repo_license,
            updated,
        ),
        f"# 기술 스택 표준 색인 (`{escape_markdown_cell(repo_name)}`)",
        "",
        f"> `docsync`가 단일 정본 `catalog.json`({len(technologies)}종 · {len(domains)}개 영역)에서 자동 생성한 문서입니다.",
        "",
        "| 영역 | 기술 수 | 문서 |",
        "| :--- | ---: | :--- |",
    ]
    for domain in domains:
        domain_id = str(domain["id"])
        filename = str(domain["filename"])
        title = escape_markdown_cell(str(domain.get("title") or domain_id))
        items = by_domain.get(domain_id) or []
        index_lines.append(f"| **{title}** | `{len(items)}` | [`{filename}`](./{filename}) |")
        rendered[filename] = _render_domain_doc(domain, items, repo_name, repo_license, updated)
    index_lines.append("")
    rendered["README.md"] = "\n".join(index_lines)
    return rendered


def _render_domain_doc(
    domain: dict[str, Any],
    items: list[dict[str, Any]],
    repo_name: str,
    repo_license: str,
    updated: str,
) -> str:
    domain_id = str(domain["id"])
    title = escape_markdown_cell(str(domain.get("title") or domain_id))
    lines = [
        _render_frontmatter(
            f"tech-stack-{domain_id}",
            f"{repo_name} {title} 기술 스택 상세 (docsync)",
            repo_license,
            updated,
        ),
        f"# {title} (`{escape_markdown_cell(repo_name)}`)",
        "",
        "| 기술 | 버전 | 고정 참조 | 사용 위치 |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for item in items:
        name = escape_markdown_cell(str(item.get("name") or item.get("id") or ""))
        version = escape_markdown_cell(str(item.get("version") or "-"))
        oss_ref = escape_markdown_cell(str(item.get("oss_ref") or "-"))
        used = ", ".join(escape_markdown_cell(str(path)) for path in (item.get("used_in") or [])[:3])
        lines.append(f"| **{name}** | `{version}` | `{oss_ref}` | {used or '-'} |")
    lines.append("")
    return "\n".join(lines)


def sync_or_check_tech_stack(
    repo_root: Path, manifest: DocsyncManifest, *, check_only: bool = False
) -> list[Finding]:
    """Validate and either render or verify tech-stack docs body-equality."""
    catalog_path = manifest.tech_stack.get("catalog_path")
    out_dir = manifest.tech_stack.get("out_dir")
    if not catalog_path or not out_dir:
        return []
    catalog, findings = validate_tech_stack_catalog(repo_root, catalog_path)
    if findings:
        return findings
    rendered_map = render_tech_stack_files(catalog, manifest.repo_license)
    for filename, content in sorted(rendered_map.items()):
        rel_out = f"{out_dir.rstrip('/')}/{filename}"
        if check_only:
            try:
                existing = safe_read_text(repo_root, rel_out)
            except FileNotFoundError:
                findings.append(Finding("TECH_DOC_MISSING", "ERROR", rel_out, 1, "Missing file"))
                continue
            _, existing_body, _ = split_frontmatter(existing)
            _, expected_body, _ = split_frontmatter(content)
            if existing_body != expected_body:
                findings.append(
                    Finding("TECH_DOC_DRIFT", "ERROR", rel_out, 1, "Tech-stack doc out of sync")
                )
        else:
            atomic_write_text(repo_root, rel_out, content)
    return findings
