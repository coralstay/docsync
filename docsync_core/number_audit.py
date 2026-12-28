# ---
# title: docsync_core-number-audit
# description: 슬롯 바깥에 하드코딩된 측정·집계 수치(비율·백분율·단위 카운트)를 경고(WARN)로 탐지하는 오프라인 문서 감사기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-28'
# updated_date: '2026-12-28'
# ---
# [왜] 이미 <!-- ds:id -->로 바인딩된 수치는 docsync check가 100% 검증하지만, 사람이나 에이전트가
#   슬롯 없이 새 측정·집계 수치를 마크다운 본문에 직접 적어 넣는 드리프트 발생 지점을 사전에 찾아내야 한다.
# [동작] YAML 머리말·코드 펜스·보간 슬롯·날짜·버전·식별자·링크 URL·HTML 태그를 제외한 본문에서
#   비율(N/M)·백분율(N%)·단위 카운트(N개/건/종/편/줄/RPS 등)를 추출해 WARN Finding 목록으로 보고한다.
# [확인] tests/test_tracked_and_number_audit.py 및 실제 3개 저장소 코퍼스 실측으로 검증한다.
# [한계] 한국어·영어 단위 휴리스틱 기반이므로 오탐 0건은 보장하지 않으며, 기본 판정은 ERROR가 아닌 WARN으로 분리한다.

"""Offline WARN-level auditor for untracked numeric measurement claims in Markdown."""

from __future__ import annotations

import re
from pathlib import Path

from docsync_core.io_guard import safe_read_text
from docsync_core.markdown_slots import FENCE_OPEN_RE, split_frontmatter
from docsync_core.models import DocsyncManifest, Finding

BLOCK_SLOT_OPEN_RE = re.compile(r'^\s*<!--\s*(?:docsync|github-metrics):start\s+id="[^"]+"\s*-->\s*$')
BLOCK_SLOT_CLOSE_RE = re.compile(r'^\s*<!--\s*(?:docsync|github-metrics):end\s+id="[^"]+"\s*-->\s*$')
INLINE_TRACKED_SLOT_RE = re.compile(
    r"<!--\s*(?:ds|gm|tv):([a-z0-9_.:-]+)\s*-->.*?<!--\s*/(?:ds|gm|tv):\1\s*-->"
)
INLINE_IGNORE_RE = re.compile(r"<!--\s*ds-ignore(?::[^>]*)?\s*-->")
HTML_TAG_RE = re.compile(r"<[^>]+>")
MD_LINK_DEST_RE = re.compile(r"\]\([^)]+\)")
HEADING_PREFIX_RE = re.compile(r"^\s*#+\s*\d+(?:\.\d+)*\.?\s*")
LIST_PREFIX_RE = re.compile(r"^\s*\d+\.\s+")
ISO_DATE_RE = re.compile(r"\b\d{4}-\d{2}(?:-\d{2})?\b")
SEMVER_RE = re.compile(r"\bv\d+(?:\.\d+){1,2}(?:-[A-Za-z0-9.-]+)?\b")
PROTOCOL_SPEC_RE = re.compile(
    r"\b(?:HTTP|TLS)/\d+(?:\.\d+)?\b"
    r"|\b(?:ADR|RFC|ISO|IEC|IEEE|OWASP|ASVS|WCAG|FF|CLI|TASK|AUDIT|DRAFT|FAIL)[-_ ]?\d+(?:[-.~/]\d+)*\b"
    r"|\b(?:Java|Python|PostgreSQL|Hibernate|Swift|Ubuntu|Rocky Linux|Spring Boot|Cloud Run|PMBOK|glibc|macOS)\s+v?\d+(?:\.\d+)*(?:[·/,]\s*v?\d+(?:\.\d+)*)*\b"
)
PATH_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*/[A-Za-z0-9_./-]+")

RATIO_CLAIM_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])`?(\d+(?:,\d{3})*\s*/\s*\d+(?:,\d{3})*)`?(?![A-Za-z0-9_./-])"
)
PERCENT_CLAIM_RE = re.compile(r"(?<![A-Za-z0-9_.-])`?(\d+(?:\.\d+)?%)`?")
UNIT_CLAIM_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])`?(\d+(?:,\d{3})*)`?\s*"
    r"(개|건|종|편|줄|권|회|파일|스위트|커밋|저장소|세션|트랙|항목|테스트|시나리오|슬롯|병합 요청)"
    r"(?![가-힣A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_.-])`?(\d+(?:,\d{3})*(?:\.\d+)?)`?\s*(RPS|MiB|GiB|USD)(?![A-Za-z0-9_])"
)


def _update_fence(line_text: str, fence_char: str, fence_len: int) -> tuple[str, int, bool]:
    stripped = line_text.rstrip("\r\n")
    if not fence_char:
        match = FENCE_OPEN_RE.match(stripped)
        if match:
            token = match.group(1)
            return token[0], len(token), True
        return "", 0, False
    close_re = re.compile(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$")
    if close_re.match(stripped):
        return "", 0, True
    return fence_char, fence_len, False


def _sanitize_line_for_audit(raw_line: str) -> tuple[str, int]:
    slot_matches = list(INLINE_TRACKED_SLOT_RE.finditer(raw_line))
    cleaned = INLINE_TRACKED_SLOT_RE.sub(" ", raw_line)
    cleaned = HTML_TAG_RE.sub(" ", cleaned)
    cleaned = MD_LINK_DEST_RE.sub("]()", cleaned)
    cleaned = HEADING_PREFIX_RE.sub("", cleaned)
    cleaned = LIST_PREFIX_RE.sub("", cleaned)
    cleaned = ISO_DATE_RE.sub(" ", cleaned)
    cleaned = SEMVER_RE.sub(" ", cleaned)
    cleaned = PROTOCOL_SPEC_RE.sub(" ", cleaned)
    cleaned = PATH_TOKEN_RE.sub(" ", cleaned)
    return cleaned, len(slot_matches)


def _extract_untracked_tokens(cleaned_line: str, ignore_set: frozenset[str]) -> list[tuple[str, str]]:
    candidates: list[tuple[int, str, str]] = []
    occupied: list[tuple[int, int]] = []
    for kind, pattern in (
        ("ratio", RATIO_CLAIM_RE),
        ("percent", PERCENT_CLAIM_RE),
        ("unit_count", UNIT_CLAIM_RE),
    ):
        for match in pattern.finditer(cleaned_line):
            start_index, end_index = match.span()
            overlaps = any(start_index < right and end_index > left for left, right in occupied)
            if overlaps:
                continue
            if kind == "unit_count":
                num_part = match.group(1) if match.group(1) is not None else match.group(3)
                unit_part = match.group(2) if match.group(2) is not None else match.group(4)
                token = f"{num_part}{unit_part}"
            else:
                token = match.group(1).replace(" ", "")
            if token in ignore_set:
                continue
            occupied.append((start_index, end_index))
            candidates.append((start_index, token, kind))
    candidates.sort(key=lambda item: item[0])
    return [(token, kind) for _, token, kind in candidates]


def audit_markdown_numbers(
    document_text: str,
    file_path: str,
    *,
    ignore_tokens: tuple[str, ...] = (),
) -> tuple[list[Finding], dict[str, int]]:
    """Scan Markdown text for untracked numeric measurement claims outside slots and code."""
    _, body, offset_lines = split_frontmatter(document_text)
    ignore_set = frozenset(ignore_tokens)
    findings: list[Finding] = []
    fence_char = ""
    fence_len = 0
    in_block_slot = False
    ignored_lines = 0
    tracked_slots_seen = 0

    for line_number, raw_line in enumerate(body.splitlines(), start=offset_lines + 1):
        fence_char, fence_len, toggled = _update_fence(raw_line, fence_char, fence_len)
        if toggled or fence_char:
            continue
        if BLOCK_SLOT_OPEN_RE.match(raw_line):
            in_block_slot = True
            tracked_slots_seen += 1
            continue
        if BLOCK_SLOT_CLOSE_RE.match(raw_line):
            in_block_slot = False
            continue
        if in_block_slot:
            continue
        if INLINE_IGNORE_RE.search(raw_line):
            ignored_lines += 1
            continue
        cleaned_line, inline_slot_count = _sanitize_line_for_audit(raw_line)
        tracked_slots_seen += inline_slot_count
        for token, claim_kind in _extract_untracked_tokens(cleaned_line, ignore_set):
            findings.append(
                Finding(
                    "UNTRACKED_NUMBER",
                    "WARN",
                    file_path,
                    line_number,
                    f"Untracked numeric metric '{token}' ({claim_kind}); bind via <!-- ds:id --> or mark ignore",
                )
            )
    stats = {
        "ignored_lines": ignored_lines,
        "tracked_slots_seen": tracked_slots_seen,
    }
    return findings, stats


def resolve_audit_target_files(
    repo_root: Path,
    manifest: DocsyncManifest | None,
    explicit_files: tuple[str, ...] = (),
) -> list[str]:
    """Resolve Markdown files to audit while skipping docsync-generated reports."""
    if explicit_files:
        return list(dict.fromkeys(explicit_files))
    if manifest is None:
        return ["README.md"] if (repo_root / "README.md").is_file() else []
    if manifest.number_audit.files:
        return list(dict.fromkeys(manifest.number_audit.files))
    generated_paths = {manifest.verification_doc, manifest.hub_output_doc}
    candidates: list[str] = []
    candidates.extend(manifest.readme_format.files)
    candidates.extend(slot_file.file_path for slot_file in manifest.slots)
    candidates.extend(manifest.documents.values())
    selected: list[str] = []
    for relpath in dict.fromkeys(candidates):
        if not relpath or relpath in generated_paths or not relpath.endswith(".md"):
            continue
        if (repo_root / relpath).is_file():
            selected.append(relpath)
    return selected


def audit_repository_numbers(
    repo_root: Path,
    manifest: DocsyncManifest | None,
    *,
    explicit_files: tuple[str, ...] = (),
) -> tuple[list[Finding], dict[str, int]]:
    """Audit selected repository Markdown documents for untracked measurement claims."""
    target_files = resolve_audit_target_files(repo_root, manifest, explicit_files)
    ignore_tokens = manifest.number_audit.ignore_tokens if manifest is not None else ()
    all_findings: list[Finding] = []
    total_ignored = 0
    total_slots = 0
    for relpath in target_files:
        text = safe_read_text(repo_root, relpath)
        file_findings, stats = audit_markdown_numbers(text, relpath, ignore_tokens=ignore_tokens)
        all_findings.extend(file_findings)
        total_ignored += stats["ignored_lines"]
        total_slots += stats["tracked_slots_seen"]
    return all_findings, {
        "files_scanned": len(target_files),
        "untracked_count": len(all_findings),
        "ignored_lines": total_ignored,
        "tracked_slots_seen": total_slots,
    }
