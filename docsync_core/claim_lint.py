# ---
# title: docsync_core-claim-lint
# description: L3 산문 주장 대조 린터·상대 링크 검증·Makefile 타깃 검사·표준 문서 포맷 린터(한글 단위·이력 면제 지원)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 마커 슬롯 바깥의 사람 서술 문장에서도 ArchUnit 20/23, TypeScript 5.8/6.0.3, 깨진 링크, 존재하지 않는
#   make 타깃 같은 드리프트가 발생한다. 한글 조사·단위(20개·23규칙) 때문에 \b가 미탐하고 이력 문서에서 오탐이
#   쏟아지는 함정을 피하면서 정확히 대조해야 한다.
# [동작] 이력 경로(docs/adr/**·CHANGELOG*·.legacy/** 등)와 비교/임계치/날짜 절을 자동 면제하고, NFC 정규화·
#   문장/셀 단위 마크다운 제거·비숫자 경계(?<!\d)...(?!\d)로 사실을 대조하며 상대 링크·make 타깃·표준 포맷을 검증한다.
# [확인] tests/test_slots_and_claim_lint.py에서 한글 단위·오탐 방지·링크·포맷 회귀 테스트로 검증한다.
# [한계] 자연어 맥락의 추상적 의미 모순까지 판정하지 않으며 선언된 수치·링크·명령·포맷 규칙에 집중한다.

"""Prose claim reconciliation linter, relative-link verifier, and format checker."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

from docsync_core.facts import resolve_fact_value
from docsync_core.io_guard import is_blocked_relative_path, resolve_under_root, safe_read_text
from docsync_core.manifest import parse_numeric_claims
from docsync_core.markdown_slots import split_frontmatter
from docsync_core.models import DocsyncManifest, Finding, NumericClaimSpec
from docsync_core.redaction import find_egress_leaks

DEFAULT_EXEMPT_PREFIXES = (
    "docs/adr/",
    "docs/reviews/weekly/",
    "docs/reports/experiments/baseline",
    "troubleshooting/",
    "CHANGELOG",
)
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
IGNORE_CLAIM_RE = re.compile(
    r'<!--\s*docsync:ignore\s+claim="([a-z0-9_.-]+)"\s+reason="([^"]+)"\s*-->'
)
MARKDOWN_LINK_RE = re.compile(r"(?<!!)\[(?:!\[[^\]]*\]\([^)]+\)|[^\]]+)\]\(([^)\s]+)\)")
MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")
INLINE_CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")
MAKE_COMMAND_RE = re.compile(
    r"(?:^|[\s;&|(])make(?:\s+[A-Za-z_][A-Za-z0-9_]*=[^\s]+)*\s+([A-Za-z0-9][A-Za-z0-9_.-]*)"
)
STRIP_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
STRIP_HTML_COMMENT_RE = re.compile(r"<!--.*?-->")
STRIP_INLINE_MD_RE = re.compile(r"[`*]+")
HISTORICAL_CLAUSE_RE = re.compile(
    r"(?:기존|대비|→|->|\bBefore\b|>=|<=|이상|하한|기준|\d{4}-\d{2}-\d{2}\s*기준)"
)
REQUIRED_FM_KEYS = frozenset(
    {"title", "description", "authors", "license", "status", "created_date", "updated_date"}
)
ALLOWED_FM_KEYS = REQUIRED_FM_KEYS | frozenset({"task", "upstream", "tags"})


def is_exempt_path(relative_path: str, extra_exempt: list[str]) -> bool:
    """Return True if path is an immutable historical or quarantined document."""
    normalized = relative_path.replace("\\", "/")
    if is_blocked_relative_path(normalized):
        return True
    for prefix in DEFAULT_EXEMPT_PREFIXES:
        if normalized.startswith(prefix) or f"/{prefix}" in normalized:
            return True
    for pattern in extra_exempt:
        if normalized.startswith(pattern.rstrip("*")):
            return True
    return False


def _strip_markdown_inline(segment: str) -> str:
    uncommented = STRIP_HTML_COMMENT_RE.sub("", segment)
    unlinked = STRIP_LINK_RE.sub(r"\1", uncommented)
    plain = STRIP_INLINE_MD_RE.sub("", unlinked)
    return unicodedata.normalize("NFC", plain)


def _iter_non_fenced_lines(body: str, start_line: int) -> list[tuple[int, str]]:
    active_lines: list[tuple[int, str]] = []
    fence_char = ""
    fence_len = 0
    for number, raw_line in enumerate(body.splitlines(), start=start_line + 1):
        stripped = raw_line.rstrip()
        if not fence_char:
            match = FENCE_RE.match(stripped)
            if match:
                fence_char = match.group(1)[0]
                fence_len = len(match.group(1))
                continue
            active_lines.append((number, raw_line))
        else:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", stripped):
                fence_char = ""
                fence_len = 0
    return active_lines


def _compare_numeric_value(
    observed: str, truth: Any, mode: str, tolerance: float
) -> bool:
    truth_str = str(truth).strip()
    if mode == "exact":
        return observed == truth_str
    if mode == "version_major":
        return observed.split(".")[0] == truth_str.split(".")[0]
    if mode == "version_major_minor":
        obs_parts = observed.split(".")[:2]
        truth_parts = truth_str.split(".")[:2]
        return obs_parts == truth_parts
    try:
        return abs(float(observed) - float(truth_str)) <= tolerance
    except ValueError:
        return False


def _extract_subject_numbers(cell_text: str, subject: str) -> list[str]:
    plain = _strip_markdown_inline(cell_text)
    if HISTORICAL_CLAUSE_RE.search(plain):
        return []
    escaped_subject = re.escape(unicodedata.normalize("NFC", subject))
    pattern = re.compile(
        rf"{escaped_subject}[^\d\n+,;·|/]{{0,18}}(?<!\d)(\d+(?:\.\d+){{0,2}})(?!\d)"
        r"(?:개|규칙|종|건|편|권|스위트|배|%)?"
    )
    return [match.group(1) for match in pattern.finditer(plain)]


def _check_claim_on_cells(
    rel_path: str,
    line_number: int,
    cells: list[str],
    claim: NumericClaimSpec,
    truth: Any,
) -> list[Finding]:
    findings: list[Finding] = []
    for cell in cells:
        for observed in _extract_subject_numbers(cell, claim.subject):
            if _compare_numeric_value(observed, truth, claim.mode, claim.tolerance):
                continue
            findings.append(
                Finding(
                    code="CLAIM_NUMERIC_DRIFT",
                    severity="ERROR",
                    path=rel_path,
                    line=line_number,
                    message=(
                        f"Claim '{claim.claim_id}' ({claim.subject}) states "
                        f"'{observed}' but facts '{claim.fact_key}' is '{truth}'"
                    ),
                )
            )
    return findings


def _check_numeric_claims_in_file(
    rel_path: str,
    lines: list[tuple[int, str]],
    claims: tuple[NumericClaimSpec, ...],
    facts: dict[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, raw_line in lines:
        ignored = {match.group(1) for match in IGNORE_CLAIM_RE.finditer(raw_line)}
        cells = raw_line.split("|") if raw_line.lstrip().startswith("|") else [raw_line]
        for claim in claims:
            if claim.claim_id in ignored:
                continue
            try:
                truth = resolve_fact_value(facts, claim.fact_key)
            except KeyError:
                findings.append(
                    Finding(
                        "CLAIM_FACT_KEY_MISSING",
                        "ERROR",
                        rel_path,
                        line_number,
                        f"Configured fact_key not found in facts: {claim.fact_key}",
                    )
                )
                continue
            findings.extend(_check_claim_on_cells(rel_path, line_number, cells, claim, truth))
    return findings


def _extract_relative_targets(line: str) -> list[str]:
    without_code = INLINE_CODE_SPAN_RE.sub("", line)
    targets = list(MARKDOWN_LINK_RE.findall(without_code))
    targets.extend(MARKDOWN_IMAGE_RE.findall(without_code))
    return targets


def _check_relative_links_in_file(
    repo_root: Path, rel_path: str, lines: list[tuple[int, str]]
) -> list[Finding]:
    findings: list[Finding] = []
    parent_dir = (repo_root / rel_path).parent.resolve()
    resolved_root = repo_root.resolve()
    for line_number, raw_line in lines:
        for raw_target in _extract_relative_targets(raw_line):
            target = raw_target.strip("<>")
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            candidate = (parent_dir / path_part).resolve()
            outside = candidate != resolved_root and resolved_root not in candidate.parents
            if outside or not candidate.exists():
                findings.append(
                    Finding(
                        code="DOC_BROKEN_LINK",
                        severity="ERROR",
                        path=rel_path,
                        line=line_number,
                        message=f"Broken or escaping relative link: {raw_target}",
                    )
                )
    return findings


def _iter_code_command_segments(body: str, start_line: int) -> list[tuple[int, str]]:
    segments: list[tuple[int, str]] = []
    fence_char = ""
    fence_len = 0
    for number, raw_line in enumerate(body.splitlines(), start=start_line + 1):
        stripped = raw_line.rstrip()
        if not fence_char:
            match = FENCE_RE.match(stripped)
            if match:
                fence_char = match.group(1)[0]
                fence_len = len(match.group(1))
                continue
            for span in INLINE_CODE_SPAN_RE.findall(raw_line):
                segments.append((number, span))
        else:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", stripped):
                fence_char = ""
                fence_len = 0
            else:
                segments.append((number, raw_line))
    return segments


def _check_make_targets_in_file(
    rel_path: str,
    full_body: str,
    start_line: int,
    known_targets: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    if not known_targets:
        return findings
    for line_number, segment in _iter_code_command_segments(full_body, start_line):
        for match in MAKE_COMMAND_RE.finditer(segment):
            target = match.group(1)
            if target not in known_targets:
                findings.append(
                    Finding(
                        code="CLAIM_UNKNOWN_MAKE_TARGET",
                        severity="ERROR",
                        path=rel_path,
                        line=line_number,
                        message=f"Documented 'make {target}' does not exist in Makefile",
                    )
                )
    return findings


def _check_frontmatter_format(rel_path: str, frontmatter: str) -> list[Finding]:
    if not frontmatter:
        return []
    findings: list[Finding] = []
    found_keys: set[str] = set()
    for index, line in enumerate(frontmatter.splitlines()[1:-1], start=2):
        if ":" not in line or line.startswith(" "):
            continue
        key = line.split(":", 1)[0].strip()
        found_keys.add(key)
        if key not in ALLOWED_FM_KEYS:
            findings.append(
                Finding(
                    code="FORMAT_FORBIDDEN_FM_KEY",
                    severity="ERROR",
                    path=rel_path,
                    line=index,
                    message=f"Custom YAML frontmatter key forbidden (F002): {key}",
                )
            )
    missing = sorted(REQUIRED_FM_KEYS - found_keys)
    if missing:
        findings.append(
            Finding(
                code="FORMAT_MISSING_FM_KEY",
                severity="ERROR",
                path=rel_path,
                line=1,
                message=f"Missing required YAML frontmatter keys: {', '.join(missing)}",
            )
        )
    return findings


def lint_repository_claims(
    repo_root: Path, manifest: DocsyncManifest, facts: dict[str, Any]
) -> list[Finding]:
    """Run prose claim reconciliation, relative-link, make-target, and format checks."""
    config = manifest.claim_lint
    files = list(config.get("files") or [])
    extra_exempt = list(config.get("exempt_paths") or [])
    claims = parse_numeric_claims(config)
    known_targets = set((facts.get("live_code") or {}).get("makefile_targets") or [])
    check_links = bool(config.get("check_relative_links", True))
    check_make = bool(config.get("check_make_targets", False))
    check_format = bool(config.get("check_format_spec", True))
    findings: list[Finding] = []
    for rel_path in files:
        if is_exempt_path(rel_path, extra_exempt):
            continue
        resolve_under_root(repo_root, rel_path)
        text = safe_read_text(repo_root, rel_path)
        frontmatter, body, offset = split_frontmatter(text)
        active_lines = _iter_non_fenced_lines(body, offset)
        if check_format:
            findings.extend(_check_frontmatter_format(rel_path, frontmatter))
            findings.extend(find_egress_leaks(text, rel_path))
        if claims:
            findings.extend(_check_numeric_claims_in_file(rel_path, active_lines, claims, facts))
        if check_links:
            findings.extend(_check_relative_links_in_file(repo_root, rel_path, active_lines))
        if check_make:
            findings.extend(_check_make_targets_in_file(rel_path, body, offset, known_targets))
    return findings
