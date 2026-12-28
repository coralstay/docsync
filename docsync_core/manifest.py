# ---
# title: docsync_core-manifest
# description: 선언적 .docsync.json 매니페스트 v2(v1 과도기 호환) 로더·허용 목록 검증기 및 LICENSE 자동 감지기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-28'
# ---
# [왜] .docsync.json에 셸 명령·바이너리 경로·임의 정규식이 들어가면 신뢰할 수 없는 풀 리퀘스트를 통해
#   지속적 통합 내 임의 코드 실행으로 이어진다. 허용된 선언적 키만 엄격히 통과시키고 대상 저장소의
#   실제 루트 LICENSE를 자동 승계해야 한다.
# [동작] .docsync.json을 safe_load_json으로 읽어 v2(project_type·documents·not_applicable·readme_format)
#   및 v1 과도기 매니페스트를 검증해 DocsyncManifest 불변 객체를 반환한다.
# [확인] tests/test_io_guard_and_security.py와 tests/test_doc_matrix_and_format.py로 검증한다.
# [한계] v1의 live_code·numeric_claims·check_make_targets 키는 파싱 오류만 방지하고 실행하지 않는다.

"""Declarative .docsync.json manifest loader, validator, and license detector."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from docsync_core.io_guard import SecurityGuardError, safe_load_json, safe_read_text
from docsync_core.models import (
    BadgeSpec,
    CollectorSpec,
    DocsyncManifest,
    HubSourceSpec,
    NumberAuditSpec,
    ReadmeFormatSpec,
    SlotBinding,
    SlotFileSpec,
)
from docsync_core.project_types import VALID_DOC_ROLES, VALID_PROJECT_TYPES

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
IDENTIFIER_RE = re.compile(r"^[a-z0-9_.-]+$")
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
VALID_MODES = frozenset({"service", "tool", "hub", "archive"})
VALID_PARSERS = frozenset(
    {
        "junit_dir",
        "junit_file",
        "jacoco_xml",
        "pitest_xml",
        "coverage_py_json",
        "mut_audit_json",
        "vitest_json",
        "ruff_json",
        "gitleaks_json",
        "trivy_config_json",
        "helm_lint_json",
        "kubeconform_json",
        "terraform_validate_json",
        "terraform_test_jsonl",
        "actionlint_json",
        "exit_code_json",
        "ops_summary_json",
        "cli_audit_json",
        "ebpf_sla_json",
        "tracked_values_json",
        "json_scalars",
    }
)
ALLOWED_V2_TOP_KEYS = frozenset(
    {
        "schema_version",
        "repository",
        "mode",
        "project_type",
        "documents",
        "not_applicable",
        "readme_format",
        "facts_output",
        "evidence_output",
        "verification_doc",
        "legacy_dir",
        "legacy_sources",
        "raw_collectors",
        "tech_stack",
        "shared_bindings",
        "slots",
        "badges",
        "number_audit",
        "hub",
    }
)
ALLOWED_V1_LEGACY_KEYS = ALLOWED_V2_TOP_KEYS | frozenset({"live_code", "claim_lint"})
ALLOWED_V1_LIVE_KEYS = frozenset(
    {
        "gradle_files",
        "package_json_files",
        "pyproject_files",
        "archunit_files",
        "tech_stack_catalog",
        "makefile_path",
        "workflow_dir",
    }
)
ALLOWED_V1_CLAIM_KEYS = frozenset(
    {
        "files",
        "exempt_paths",
        "check_relative_links",
        "check_make_targets",
        "check_format_spec",
        "numeric_claims",
    }
)
ALLOWED_TECH_STACK_KEYS = frozenset({"catalog_path", "out_dir"})
ALLOWED_README_FORMAT_KEYS = frozenset(
    {
        "files",
        "check_summary_card",
        "check_sections",
        "forbid_heading_emoji",
        "check_relative_links",
        "check_tables",
        "max_readme_lines",
        "min_doc_chars",
    }
)


def detect_repo_license(repo_root: Path) -> str:
    """Detect SPDX license identifier from repository root LICENSE file."""
    license_file = repo_root / "LICENSE"
    if not license_file.is_file() or license_file.is_symlink():
        return "LicenseRef-UNLICENSED"
    snippet = safe_read_text(repo_root, "LICENSE", max_bytes=200_000)[:800].upper()
    if "GNU AFFERO GENERAL PUBLIC LICENSE" in snippet:
        return "AGPL-3.0-only"
    if "APACHE LICENSE" in snippet and "VERSION 2.0" in snippet:
        return "Apache-2.0"
    if "GNU GENERAL PUBLIC LICENSE" in snippet and "VERSION 2" in snippet:
        return "GPL-2.0-only"
    if "GNU GENERAL PUBLIC LICENSE" in snippet and "VERSION 3" in snippet:
        return "GPL-3.0-only"
    if "MIT LICENSE" in snippet or "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE" in snippet:
        return "MIT"
    return "LicenseRef-UNLICENSED"


def _require_allowed_keys(mapping: dict[str, Any], allowed: frozenset[str], section: str) -> None:
    extra = sorted(set(mapping.keys()) - allowed)
    if extra:
        raise SecurityGuardError(f"Unknown keys in {section}: {', '.join(extra)}")


def _parse_collectors(raw_items: list[Any]) -> tuple[CollectorSpec, ...]:
    allowed = frozenset(
        {"id", "parser", "raw_path", "title", "min_score", "max_age_days", "optional"}
    )
    collectors: list[CollectorSpec] = []
    seen_ids: set[str] = set()
    for item in raw_items:
        if not isinstance(item, dict):
            raise SecurityGuardError("Collector entry must be an object")
        _require_allowed_keys(item, allowed, "raw_collectors[]")
        collector_id = str(item.get("id") or "")
        parser = str(item.get("parser") or "")
        if not IDENTIFIER_RE.match(collector_id) or collector_id in seen_ids:
            raise SecurityGuardError(f"Invalid or duplicate collector id: {collector_id}")
        if parser not in VALID_PARSERS:
            raise SecurityGuardError(f"Unsupported collector parser: {parser}")
        seen_ids.add(collector_id)
        collectors.append(
            CollectorSpec(
                collector_id=collector_id,
                parser=parser,
                raw_path=str(item.get("raw_path") or ""),
                title=str(item.get("title") or collector_id),
                min_score=float(item["min_score"]) if "min_score" in item else None,
                max_age_days=int(item["max_age_days"]) if "max_age_days" in item else None,
                optional=bool(item.get("optional", False)),
            )
        )
    return tuple(collectors)


def _parse_binding_map(raw_bindings: Any, section: str) -> dict[str, SlotBinding]:
    if not isinstance(raw_bindings, dict):
        raise SecurityGuardError(f"{section} must be an object")
    parsed: dict[str, SlotBinding] = {}
    for slot_id, spec in sorted(raw_bindings.items()):
        slot_key = str(slot_id)
        if not IDENTIFIER_RE.match(slot_key) or not isinstance(spec, dict):
            raise SecurityGuardError(f"Invalid slot binding: {slot_key}")
        _require_allowed_keys(spec, frozenset({"kind", "template"}), f"{section}.{slot_key}")
        kind = str(spec.get("kind") or "block")
        if kind not in {"block", "inline"}:
            raise SecurityGuardError(f"Invalid slot kind: {kind}")
        parsed[slot_key] = SlotBinding(slot_key, kind, str(spec.get("template") or ""), True)
    return parsed


def _parse_shared_bindings(raw_shared: Any) -> dict[str, SlotBinding]:
    if not raw_shared:
        return {}
    return _parse_binding_map(raw_shared, "shared_bindings")


def _resolve_slot_target_files(entry: dict[str, Any]) -> list[str]:
    has_single = "file" in entry
    has_multi = "files" in entry
    if has_single == has_multi:
        raise SecurityGuardError("Slot entry must specify exactly one of 'file' or 'files'")
    if has_single:
        file_path = str(entry.get("file") or "").strip()
        if not file_path:
            raise SecurityGuardError("Empty 'file' in slots[]")
        return [file_path]
    raw_files = entry.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise SecurityGuardError("'files' in slots[] must be a non-empty list")
    resolved_files = [str(item).strip() for item in raw_files if str(item).strip()]
    if len(resolved_files) != len(raw_files):
        raise SecurityGuardError("Empty path inside slots[].files")
    return resolved_files


def _merge_entry_bindings(
    entry: dict[str, Any], shared_bindings: dict[str, SlotBinding]
) -> tuple[SlotBinding, ...]:
    merged: dict[str, SlotBinding] = {}
    if bool(entry.get("allow_shared_optional", False)):
        for slot_id, shared in shared_bindings.items():
            merged[slot_id] = SlotBinding(shared.slot_id, shared.kind, shared.template, False)
    for shared_name in entry.get("use_shared") or []:
        shared_key = str(shared_name)
        if shared_key not in shared_bindings:
            raise SecurityGuardError(f"Unknown shared slot in use_shared: {shared_key}")
        shared = shared_bindings[shared_key]
        merged[shared_key] = SlotBinding(shared.slot_id, shared.kind, shared.template, True)
    if "bindings" in entry and entry["bindings"] is not None:
        merged.update(_parse_binding_map(entry["bindings"], "slots"))
    if not merged:
        raise SecurityGuardError("Slot entry requires bindings, use_shared, or allow_shared_optional")
    return tuple(merged[key] for key in sorted(merged))


def _parse_slots(
    raw_items: list[Any], shared_bindings: dict[str, SlotBinding]
) -> tuple[SlotFileSpec, ...]:
    allowed = frozenset({"file", "files", "bindings", "use_shared", "allow_shared_optional"})
    slot_files: list[SlotFileSpec] = []
    for entry in raw_items:
        if not isinstance(entry, dict):
            raise SecurityGuardError("Slot file entry must be an object")
        _require_allowed_keys(entry, allowed, "slots[]")
        target_files = _resolve_slot_target_files(entry)
        entry_bindings = _merge_entry_bindings(entry, shared_bindings)
        for target_file in target_files:
            slot_files.append(SlotFileSpec(target_file, entry_bindings))
    return tuple(slot_files)


def _parse_number_audit(raw_audit: Any) -> NumberAuditSpec:
    if not raw_audit:
        return NumberAuditSpec()
    if not isinstance(raw_audit, dict):
        raise SecurityGuardError("number_audit must be an object")
    _require_allowed_keys(raw_audit, frozenset({"files", "ignore_tokens"}), "number_audit")
    files = tuple(str(item) for item in (raw_audit.get("files") or ()))
    ignore_tokens = tuple(str(item) for item in (raw_audit.get("ignore_tokens") or ()))
    return NumberAuditSpec(files=files, ignore_tokens=ignore_tokens)


def _parse_badges(raw_items: list[Any]) -> tuple[BadgeSpec, ...]:
    allowed = frozenset({"output", "label", "value_template", "color", "label_color"})
    badges: list[BadgeSpec] = []
    for item in raw_items:
        if not isinstance(item, dict):
            raise SecurityGuardError("Badge entry must be an object")
        _require_allowed_keys(item, allowed, "badges[]")
        color = str(item.get("color") or "")
        label_color = str(item.get("label_color") or "#24292f")
        if not HEX_COLOR_RE.match(color) or not HEX_COLOR_RE.match(label_color):
            raise SecurityGuardError(f"Invalid hex badge color: {color} / {label_color}")
        badges.append(
            BadgeSpec(
                output=str(item.get("output") or ""),
                label=str(item.get("label") or ""),
                value_template=str(item.get("value_template") or ""),
                color=color,
                label_color=label_color,
            )
        )
    return tuple(badges)


def _parse_single_hub_source(item: Any) -> HubSourceSpec:
    allowed = frozenset(
        {"slug", "repository", "local_relpath", "facts_relpath", "evidence_relpath"}
    )
    if not isinstance(item, dict):
        raise SecurityGuardError("Hub source entry must be an object")
    _require_allowed_keys(item, allowed, "hub.sources[]")
    slug = str(item.get("slug") or "")
    repo = str(item.get("repository") or "")
    local_relpath = str(item.get("local_relpath") or "")
    if not IDENTIFIER_RE.match(slug) or not REPO_SLUG_RE.match(repo):
        raise SecurityGuardError(f"Invalid hub source slug/repository: {slug} / {repo}")
    if local_relpath and (
        local_relpath.startswith(("/", "\\")) or ".." in Path(local_relpath).parts
    ):
        raise SecurityGuardError(f"Unsafe hub source local_relpath: {local_relpath}")
    return HubSourceSpec(
        slug=slug,
        repository=repo,
        facts_relpath=str(item.get("facts_relpath") or "docs/docsync/facts.v1.json"),
        local_relpath=local_relpath,
        evidence_relpath=str(item.get("evidence_relpath") or ""),
    )


def _parse_hub_sources(raw_hub: dict[str, Any]) -> tuple[str, str, tuple[HubSourceSpec, ...]]:
    if not raw_hub:
        return "", "", ()
    _require_allowed_keys(raw_hub, frozenset({"output_doc", "summary_output", "sources"}), "hub")
    sources = tuple(_parse_single_hub_source(item) for item in (raw_hub.get("sources") or []))
    return (
        str(raw_hub.get("output_doc") or "docs/docsync/HUB.md"),
        str(raw_hub.get("summary_output") or "docs/docsync/hub-summary.v1.json"),
        sources,
    )


def _parse_role_mapping(raw_map: Any, section: str) -> dict[str, str]:
    if not raw_map:
        return {}
    if not isinstance(raw_map, dict):
        raise SecurityGuardError(f"{section} must be an object")
    cleaned: dict[str, str] = {}
    for role, value in sorted(raw_map.items()):
        role_key = str(role)
        if role_key not in VALID_DOC_ROLES:
            raise SecurityGuardError(f"Unknown document role in {section}: {role_key}")
        if not isinstance(value, str) or not value.strip():
            raise SecurityGuardError(f"Empty value for role '{role_key}' in {section}")
        cleaned[role_key] = value.strip()
    return cleaned


def _validate_legacy_v1_sections(raw: dict[str, Any]) -> None:
    raw_live = raw.get("live_code") or {}
    if not isinstance(raw_live, dict):
        raise SecurityGuardError("live_code must be an object")
    _require_allowed_keys(raw_live, ALLOWED_V1_LIVE_KEYS, "live_code")
    raw_claim = raw.get("claim_lint") or {}
    if not isinstance(raw_claim, dict):
        raise SecurityGuardError("claim_lint must be an object")
    _require_allowed_keys(raw_claim, ALLOWED_V1_CLAIM_KEYS, "claim_lint")


def _parse_readme_format(raw: dict[str, Any], schema_version: int) -> ReadmeFormatSpec:
    if schema_version == 1 and "readme_format" not in raw:
        _validate_legacy_v1_sections(raw)
        raw_claim = raw.get("claim_lint") or {}
        files = tuple(str(item) for item in (raw_claim.get("files") or ()))
        return ReadmeFormatSpec(
            files=files,
            check_summary_card=False,
            check_sections=False,
            forbid_heading_emoji=False,
            check_relative_links=bool(raw_claim.get("check_relative_links", True)),
            check_tables=True,
            max_readme_lines=0,
        )
    raw_fmt = raw.get("readme_format") or {}
    if not isinstance(raw_fmt, dict):
        raise SecurityGuardError("readme_format must be an object")
    _require_allowed_keys(raw_fmt, ALLOWED_README_FORMAT_KEYS, "readme_format")
    files = tuple(str(item) for item in (raw_fmt.get("files") or ["README.md"]))
    min_chars = int(raw_fmt.get("min_doc_chars", 40))
    max_lines = int(raw_fmt.get("max_readme_lines", 220))
    if min_chars < 1 or max_lines < 0:
        raise SecurityGuardError("readme_format numeric thresholds out of range")
    return ReadmeFormatSpec(
        files=files,
        check_summary_card=bool(raw_fmt.get("check_summary_card", True)),
        check_sections=bool(raw_fmt.get("check_sections", True)),
        forbid_heading_emoji=bool(raw_fmt.get("forbid_heading_emoji", True)),
        check_relative_links=bool(raw_fmt.get("check_relative_links", True)),
        check_tables=bool(raw_fmt.get("check_tables", True)),
        max_readme_lines=max_lines,
        min_doc_chars=min_chars,
    )


def _str_or_default(mapping: dict[str, Any], key: str, default: str) -> str:
    raw = mapping.get(key)
    return str(raw) if raw else default


def _infer_mode_from_project_type(project_type: str) -> str:
    if project_type == "profile_hub":
        return "hub"
    if project_type == "web_service":
        return "service"
    if project_type in {"research_archive", "learning_track"}:
        return "archive"
    return "tool"


def _build_manifest_object(
    raw: dict[str, Any], repo_license: str, schema_version: int, project_type: str, mode: str
) -> DocsyncManifest:
    hub_doc, hub_summary, hub_sources = _parse_hub_sources(raw.get("hub") or {})
    raw_tech = raw.get("tech_stack") or {}
    if not isinstance(raw_tech, dict):
        raise SecurityGuardError("tech_stack must be an object")
    _require_allowed_keys(raw_tech, ALLOWED_TECH_STACK_KEYS, "tech_stack")
    shared_bindings = _parse_shared_bindings(raw.get("shared_bindings"))
    return DocsyncManifest(
        repository=str(raw["repository"]),
        mode=mode,
        repo_license=repo_license,
        schema_version=schema_version,
        project_type=project_type,
        documents=_parse_role_mapping(raw.get("documents"), "documents"),
        not_applicable=_parse_role_mapping(raw.get("not_applicable"), "not_applicable"),
        readme_format=_parse_readme_format(raw, schema_version),
        facts_output=_str_or_default(raw, "facts_output", "docs/docsync/facts.v1.json"),
        evidence_output=_str_or_default(raw, "evidence_output", "docs/docsync/evidence.v1.json"),
        verification_doc=_str_or_default(raw, "verification_doc", "docs/docsync/VERIFICATION.md"),
        legacy_dir=_str_or_default(raw, "legacy_dir", "docs/.legacy"),
        legacy_sources=tuple(str(entry) for entry in (raw.get("legacy_sources") or [])),
        raw_collectors=_parse_collectors(raw.get("raw_collectors") or []),
        tech_stack={str(key): str(item) for key, item in raw_tech.items()},
        slots=_parse_slots(raw.get("slots") or [], shared_bindings),
        badges=_parse_badges(raw.get("badges") or []),
        number_audit=_parse_number_audit(raw.get("number_audit")),
        hub_output_doc=hub_doc,
        hub_summary_output=hub_summary,
        hub_sources=hub_sources,
    )


def _resolve_project_type_and_mode(raw: dict[str, Any], version: int) -> tuple[str, str]:
    project_type = str(raw.get("project_type") or "")
    if version == 2:
        if project_type not in VALID_PROJECT_TYPES:
            raise SecurityGuardError(f"Manifest v2 requires valid project_type: {project_type}")
        mode = str(raw.get("mode") or _infer_mode_from_project_type(project_type))
    else:
        if project_type and project_type not in VALID_PROJECT_TYPES:
            raise SecurityGuardError(f"Invalid project_type: {project_type}")
        mode = str(raw.get("mode") or "")
    if mode not in VALID_MODES:
        raise SecurityGuardError(f"Invalid manifest mode: {mode}")
    return project_type, mode


def load_manifest(repo_root: Path, manifest_relpath: str = ".docsync.json") -> DocsyncManifest:
    """Load and strictly validate a repository's declarative .docsync.json manifest."""
    raw = safe_load_json(repo_root, manifest_relpath)
    if not isinstance(raw, dict):
        raise SecurityGuardError("Manifest top-level must be a JSON object")
    version = raw.get("schema_version")
    if type(version) is not int or version not in (1, 2):
        raise SecurityGuardError("Manifest schema_version must be integer 1 or 2")
    allowed_top = ALLOWED_V2_TOP_KEYS if version == 2 else ALLOWED_V1_LEGACY_KEYS
    _require_allowed_keys(raw, allowed_top, manifest_relpath)
    repository = str(raw.get("repository") or "")
    if not REPO_SLUG_RE.match(repository):
        raise SecurityGuardError(f"Invalid repository slug: {repository}")
    project_type, mode = _resolve_project_type_and_mode(raw, version)
    return _build_manifest_object(raw, detect_repo_license(repo_root), version, project_type, mode)
