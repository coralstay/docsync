# ---
# title: docsync_core-manifest
# description: 선언적 .docsync.json 매니페스트 로더·허용 목록 검증기 및 대상 저장소 루트 LICENSE 자동 감지기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] .docsync.json에 셸 명령·바이너리 경로·임의 정규식이 들어가면 신뢰할 수 없는 풀 리퀘스트를 통해
#   지속적 통합 내 임의 코드 실행으로 이어진다. 허용된 선언적 키만 엄격히 통과시키고 대상 저장소의
#   실제 루트 LICENSE를 자동 승계해야 한다.
# [동작] .docsync.json을 safe_load_json으로 읽어 최상위·하위 허용 키와 정규식 형식을 검증하고
#   DocsyncManifest 불변 객체를 반환한다.
# [확인] tests/test_io_guard_and_security.py와 tests/test_facts_and_parsers.py로 검증한다.
# [한계] 매니페스트 스키마 버전 1만 지원하며 선언되지 않은 확장 키는 실패 닫힘(fail-closed)으로 거부한다.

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
    NumericClaimSpec,
    SlotBinding,
    SlotFileSpec,
)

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
    }
)
ALLOWED_TOP_KEYS = frozenset(
    {
        "schema_version",
        "repository",
        "mode",
        "facts_output",
        "evidence_output",
        "verification_doc",
        "legacy_dir",
        "legacy_sources",
        "live_code",
        "raw_collectors",
        "tech_stack",
        "slots",
        "badges",
        "claim_lint",
        "hub",
    }
)


ALLOWED_LIVE_CODE_KEYS = frozenset(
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
ALLOWED_TECH_STACK_KEYS = frozenset({"catalog_path", "out_dir"})
ALLOWED_CLAIM_LINT_KEYS = frozenset(
    {
        "files",
        "exempt_paths",
        "check_relative_links",
        "check_make_targets",
        "check_format_spec",
        "numeric_claims",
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


def _parse_slots(raw_items: list[Any]) -> tuple[SlotFileSpec, ...]:
    slot_files: list[SlotFileSpec] = []
    for entry in raw_items:
        if not isinstance(entry, dict):
            raise SecurityGuardError("Slot file entry must be an object")
        _require_allowed_keys(entry, frozenset({"file", "bindings"}), "slots[]")
        raw_bindings = entry.get("bindings")
        if not isinstance(raw_bindings, dict):
            raise SecurityGuardError("Slot bindings must be an object")
        bindings: list[SlotBinding] = []
        for slot_id, spec in sorted(raw_bindings.items()):
            if not IDENTIFIER_RE.match(str(slot_id)) or not isinstance(spec, dict):
                raise SecurityGuardError(f"Invalid slot binding: {slot_id}")
            _require_allowed_keys(spec, frozenset({"kind", "template"}), f"slots.{slot_id}")
            kind = str(spec.get("kind") or "block")
            if kind not in {"block", "inline"}:
                raise SecurityGuardError(f"Invalid slot kind: {kind}")
            bindings.append(SlotBinding(str(slot_id), kind, str(spec.get("template") or "")))
        slot_files.append(SlotFileSpec(str(entry.get("file") or ""), tuple(bindings)))
    return tuple(slot_files)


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


def parse_numeric_claims(claim_lint: dict[str, Any]) -> tuple[NumericClaimSpec, ...]:
    """Validate and convert numeric_claims list inside claim_lint config."""
    allowed = frozenset({"id", "subject", "fact_key", "mode", "tolerance"})
    valid_modes = frozenset({"exact", "version_major_minor", "version_major", "tolerance"})
    claims: list[NumericClaimSpec] = []
    for item in claim_lint.get("numeric_claims") or []:
        if not isinstance(item, dict):
            raise SecurityGuardError("numeric_claims entry must be an object")
        _require_allowed_keys(item, allowed, "claim_lint.numeric_claims[]")
        mode = str(item.get("mode") or "exact")
        if mode not in valid_modes:
            raise SecurityGuardError(f"Invalid numeric claim mode: {mode}")
        claims.append(
            NumericClaimSpec(
                claim_id=str(item.get("id") or ""),
                subject=str(item.get("subject") or ""),
                fact_key=str(item.get("fact_key") or ""),
                mode=mode,
                tolerance=float(item.get("tolerance", 0.0)),
            )
        )
    return tuple(claims)


def _str_or_default(mapping: dict[str, Any], key: str, default: str) -> str:
    raw = mapping.get(key)
    return str(raw) if raw else default


def _validate_nested_sections(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str], dict[str, Any]]:
    raw_live = raw.get("live_code") or {}
    if not isinstance(raw_live, dict):
        raise SecurityGuardError("live_code must be an object")
    _require_allowed_keys(raw_live, ALLOWED_LIVE_CODE_KEYS, "live_code")
    raw_tech = raw.get("tech_stack") or {}
    if not isinstance(raw_tech, dict):
        raise SecurityGuardError("tech_stack must be an object")
    _require_allowed_keys(raw_tech, ALLOWED_TECH_STACK_KEYS, "tech_stack")
    raw_claim = raw.get("claim_lint") or {}
    if not isinstance(raw_claim, dict):
        raise SecurityGuardError("claim_lint must be an object")
    _require_allowed_keys(raw_claim, ALLOWED_CLAIM_LINT_KEYS, "claim_lint")
    parse_numeric_claims(raw_claim)
    return dict(raw_live), {str(key): str(item) for key, item in raw_tech.items()}, dict(raw_claim)


def _build_manifest_object(raw: dict[str, Any], repo_license: str) -> DocsyncManifest:
    hub_doc, hub_summary, hub_sources = _parse_hub_sources(raw.get("hub") or {})
    live_code, tech_stack, claim_lint = _validate_nested_sections(raw)
    return DocsyncManifest(
        repository=str(raw["repository"]),
        mode=str(raw["mode"]),
        repo_license=repo_license,
        facts_output=_str_or_default(raw, "facts_output", "docs/docsync/facts.v1.json"),
        evidence_output=_str_or_default(raw, "evidence_output", "docs/docsync/evidence.v1.json"),
        verification_doc=_str_or_default(raw, "verification_doc", "docs/docsync/VERIFICATION.md"),
        legacy_dir=_str_or_default(raw, "legacy_dir", "docs/.legacy"),
        legacy_sources=tuple(str(entry) for entry in (raw.get("legacy_sources") or [])),
        live_code=live_code,
        raw_collectors=_parse_collectors(raw.get("raw_collectors") or []),
        tech_stack=tech_stack,
        slots=_parse_slots(raw.get("slots") or []),
        badges=_parse_badges(raw.get("badges") or []),
        claim_lint=claim_lint,
        hub_output_doc=hub_doc,
        hub_summary_output=hub_summary,
        hub_sources=hub_sources,
    )


def load_manifest(repo_root: Path, manifest_relpath: str = ".docsync.json") -> DocsyncManifest:
    """Load and strictly validate a repository's declarative .docsync.json manifest."""
    raw = safe_load_json(repo_root, manifest_relpath)
    if not isinstance(raw, dict):
        raise SecurityGuardError("Manifest top-level must be a JSON object")
    _require_allowed_keys(raw, ALLOWED_TOP_KEYS, manifest_relpath)
    version = raw.get("schema_version")
    if type(version) is not int or version != 1:
        raise SecurityGuardError("Manifest schema_version must equal integer 1")
    repository = str(raw.get("repository") or "")
    mode = str(raw.get("mode") or "")
    if not REPO_SLUG_RE.match(repository) or mode not in VALID_MODES:
        raise SecurityGuardError(f"Invalid repository or mode: {repository} / {mode}")
    return _build_manifest_object(raw, detect_repo_license(repo_root))
