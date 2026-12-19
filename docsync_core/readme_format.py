# ---
# title: docsync_core-readme-format
# description: 결정론적 README 5단 요약·표·상대 링크 검증기 및 프로젝트 유형별 표준 README·문서 스캐폴더
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 정규식 산문 숫자 추측 대신, 모든 저장소 README.md의 공통 5단 요약 형식·표 열 정합성·
#   상대 링크 실존·유형별 필수 문서 연결을 기계적으로 보장하고 표준 초안을 제안해야 한다.
# [동작] README.md의 단일 H1·5단 요약 라벨·파이프 표·상대 링크·유출을 검사하고 doc_matrix와 연동하며,
#   scaffold 명령으로 5단 요약 카드와 미존재 필수 문서 스텁(O_CREAT|O_EXCL, 덮어쓰기 금지)을 생성한다.
# [확인] tests/test_doc_matrix_and_format.py에서 정상·누락·표 오류·스캐폴딩 비덮어쓰기를 검증한다.
# [한계] YAML 머리말 7필드 검증은 중복 방지를 위해 ~/githubs/bin/source-header에 전담 위임한다.

"""Deterministic README format linter, table/link verifier, and document scaffolder."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from docsync_core.doc_matrix import STUB_MARKER, verify_document_matrix
from docsync_core.io_guard import is_blocked_relative_path, resolve_under_root, safe_read_text
from docsync_core.markdown_slots import split_frontmatter
from docsync_core.models import DocsyncManifest, Finding
from docsync_core.project_types import DOC_ROLES, get_project_type_spec
from docsync_core.redaction import find_egress_leaks

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
H1_RE = re.compile(r"^#\s+\S")
H2_RE = re.compile(r"^##\s+(.+)$")
ANY_HEADING_RE = re.compile(r"^#{1,6}\s+(.+)$")
EMOJI_RE = re.compile(
    r"[\U0001F300-\U0001FAFF\u2600-\u27BF\u23E9-\u23FA\u2B50\uFE0F]"
)
SUMMARY_BULLET_RE = re.compile(r"^\s*[-*]\s+\*\*(.+?)\*\*\s*:\s*(.*)$")
TABLE_SEP_RE = re.compile(r"^\|(?:\s*:?-+:?\s*\|)+$")
MARKDOWN_LINK_RE = re.compile(r"(?<!!)\[(?:!\[[^\]]*\]\([^)]+\)|[^\]]+)\]\(([^)\s]+)\)")
MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")
INLINE_CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")


def _iter_non_fenced_lines(body: str, start_line: int) -> list[tuple[int, str]]:
    active: list[tuple[int, str]] = []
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
            active.append((number, raw_line))
        elif re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", stripped):
            fence_char = ""
            fence_len = 0
    return active


def _split_table_cells(row: str) -> list[str]:
    trimmed = row.strip()
    if trimmed.startswith("|"):
        trimmed = trimmed[1:]
    if trimmed.endswith("|"):
        trimmed = trimmed[:-1]
    return re.split(r"(?<!\\)\|", trimmed)


def _check_tables_in_lines(rel_path: str, lines: list[tuple[int, str]]) -> list[Finding]:
    findings: list[Finding] = []
    block: list[tuple[int, str]] = []

    def _flush() -> None:
        if len(block) < 2:
            block.clear()
            return
        header_cols = len(_split_table_cells(block[0][1]))
        sep_line_no, sep_text = block[1]
        if not TABLE_SEP_RE.match(sep_text.strip()):
            findings.append(
                Finding(
                    "README_TABLE_MALFORMED",
                    "ERROR",
                    rel_path,
                    sep_line_no,
                    "Markdown table missing valid alignment separator row",
                )
            )
            block.clear()
            return
        for line_no, text in block[1:]:
            if len(_split_table_cells(text)) != header_cols:
                findings.append(
                    Finding(
                        "README_TABLE_MALFORMED",
                        "ERROR",
                        rel_path,
                        line_no,
                        f"Table row column count differs from header ({header_cols})",
                    )
                )
        block.clear()

    for line_no, raw_line in lines:
        stripped = raw_line.strip()
        if stripped.startswith("|") and stripped.endswith("|") and len(stripped) >= 2:
            block.append((line_no, raw_line))
        else:
            _flush()
    _flush()
    return findings


def _check_relative_links_in_lines(
    repo_root: Path, rel_path: str, lines: list[tuple[int, str]]
) -> list[Finding]:
    findings: list[Finding] = []
    parent_dir = (repo_root / rel_path).parent.resolve()
    resolved_root = repo_root.resolve()
    for line_number, raw_line in lines:
        without_code = INLINE_CODE_SPAN_RE.sub("", raw_line)
        targets = list(MARKDOWN_LINK_RE.findall(without_code))
        targets.extend(MARKDOWN_IMAGE_RE.findall(without_code))
        for raw_target in targets:
            target = raw_target.strip("<>")
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0].split("?", 1)[0]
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


def _extract_summary_labels(lines: list[tuple[int, str]]) -> dict[str, tuple[int, str]]:
    found: dict[str, tuple[int, str]] = {}
    for line_no, text in lines:
        match = SUMMARY_BULLET_RE.match(text)
        if not match:
            continue
        label = match.group(1).strip()
        if label not in found:
            found[label] = (line_no, match.group(2).strip())
    return found


def _check_summary_card_labels(
    rel_path: str, lines: list[tuple[int, str]], expected_labels: tuple[str, ...]
) -> list[Finding]:
    findings: list[Finding] = []
    found_labels = _extract_summary_labels(lines)
    last_line = -1
    for expected in expected_labels:
        entry = found_labels.get(expected)
        if entry is None:
            findings.append(
                Finding(
                    code="README_SUMMARY_MISSING",
                    severity="ERROR",
                    path=rel_path,
                    line=1,
                    message=f"Missing required 5-part summary bullet '- **{expected}**: ...'",
                )
            )
            continue
        line_no, value = entry
        if not value:
            findings.append(
                Finding(
                    code="README_SUMMARY_EMPTY",
                    severity="ERROR",
                    path=rel_path,
                    line=line_no,
                    message=f"Summary bullet '- **{expected}**:' must not be empty",
                )
            )
        if line_no < last_line:
            findings.append(
                Finding(
                    code="README_SUMMARY_ORDER",
                    severity="ERROR",
                    path=rel_path,
                    line=line_no,
                    message=f"Summary bullet '- **{expected}**:' is out of canonical order",
                )
            )
        last_line = max(last_line, line_no)
    return findings


def _check_heading_emojis(rel_path: str, lines: list[tuple[int, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, text in lines:
        heading = ANY_HEADING_RE.match(text.strip())
        if heading and EMOJI_RE.search(heading.group(1)):
            findings.append(
                Finding(
                    code="README_HEADING_EMOJI",
                    severity="ERROR",
                    path=rel_path,
                    line=line_no,
                    message=f"Decorative emoji forbidden in Markdown heading: {heading.group(1)}",
                )
            )
    return findings


def _check_standard_sections(
    rel_path: str, lines: list[tuple[int, str]], expected_sections: tuple[str, ...]
) -> list[Finding]:
    found_h2: dict[str, int] = {}
    for line_no, text in lines:
        match = H2_RE.match(text.strip())
        if match:
            title = match.group(1).strip()
            if title not in found_h2:
                found_h2[title] = line_no
    findings: list[Finding] = []
    last_line = -1
    for expected in expected_sections:
        line_no = found_h2.get(expected)
        if line_no is None:
            findings.append(
                Finding(
                    code="README_SECTION_MISSING",
                    severity="ERROR",
                    path=rel_path,
                    line=1,
                    message=f"Missing standard H2 section '## {expected}'",
                )
            )
            continue
        if line_no < last_line:
            findings.append(
                Finding(
                    code="README_SECTION_ORDER",
                    severity="ERROR",
                    path=rel_path,
                    line=line_no,
                    message=f"Standard H2 section '## {expected}' is out of canonical order",
                )
            )
        last_line = max(last_line, line_no)
    return findings


def _check_line_budget(rel_path: str, body: str, max_lines: int) -> list[Finding]:
    body_lines = len(body.splitlines())
    if max_lines <= 0 or body_lines <= max_lines:
        return []
    return [
        Finding(
            code="README_TOO_LONG",
            severity="WARN",
            path=rel_path,
            line=1,
            message=(
                f"README.md body has {body_lines} lines (limit {max_lines}); "
                "move detailed guides to docs/ and keep README concise"
            ),
        )
    ]


def _check_readme_h1_and_summary(
    rel_path: str, body: str, lines: list[tuple[int, str]], manifest: DocsyncManifest
) -> list[Finding]:
    findings: list[Finding] = []
    h1_lines = [num for num, text in lines if H1_RE.match(text.strip())]
    if len(h1_lines) != 1:
        findings.append(
            Finding(
                code="README_H1_COUNT",
                severity="ERROR",
                path=rel_path,
                line=h1_lines[0] if h1_lines else 1,
                message=f"README.md must contain exactly 1 top-level H1 heading (found {len(h1_lines)})",
            )
        )
    fmt = manifest.readme_format
    if fmt.forbid_heading_emoji:
        findings.extend(_check_heading_emojis(rel_path, lines))
    if not manifest.project_type:
        return findings
    spec = get_project_type_spec(manifest.project_type)
    if fmt.check_summary_card and spec.require_five_part_summary:
        findings.extend(_check_summary_card_labels(rel_path, lines, spec.summary_labels))
    if fmt.check_sections and spec.required_h2_sections:
        findings.extend(_check_standard_sections(rel_path, lines, spec.required_h2_sections))
    if spec.require_five_part_summary:
        findings.extend(_check_line_budget(rel_path, body, fmt.max_readme_lines))
    return findings


def lint_repository_format(repo_root: Path, manifest: DocsyncManifest) -> list[Finding]:
    """Run deterministic README 5-part format, table, link, egress, and document-matrix checks."""
    findings: list[Finding] = []
    if manifest.schema_version == 1:
        findings.append(
            Finding(
                code="DEPRECATED_SCHEMA_V1",
                severity="WARN",
                path=".docsync.json",
                line=1,
                message="schema_version 1 is deprecated; migrate to schema_version 2 with project_type",
            )
        )
    fmt = manifest.readme_format
    readme_text = ""
    for rel_path in fmt.files:
        if is_blocked_relative_path(rel_path):
            continue
        target = resolve_under_root(repo_root, rel_path)
        if not target.is_file():
            findings.append(
                Finding("FORMAT_FILE_MISSING", "ERROR", rel_path, 1, f"Missing document: {rel_path}")
            )
            continue
        text = safe_read_text(repo_root, rel_path)
        if rel_path == "README.md":
            readme_text = text
        _, body, offset = split_frontmatter(text)
        active_lines = _iter_non_fenced_lines(body, offset)
        findings.extend(find_egress_leaks(text, rel_path))
        if fmt.check_relative_links:
            findings.extend(_check_relative_links_in_lines(repo_root, rel_path, active_lines))
        if fmt.check_tables:
            findings.extend(_check_tables_in_lines(rel_path, active_lines))
        if rel_path == "README.md":
            findings.extend(_check_readme_h1_and_summary(rel_path, body, active_lines, manifest))
    if not readme_text and (repo_root / "README.md").is_file():
        readme_text = safe_read_text(repo_root, "README.md")
    findings.extend(verify_document_matrix(repo_root, manifest, readme_text))
    return findings


def _create_stub_exclusively(repo_root: Path, rel_path: str, content: str) -> bool:
    target = resolve_under_root(repo_root, rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(target), flags, 0o644)
    except FileExistsError:
        return False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    except Exception:
        target.unlink(missing_ok=True)
        raise
    return True


def _render_stub_doc(role_id: str, title_ko: str, repo_license: str) -> str:
    return (
        "---\n"
        f"title: {role_id}\n"
        f"description: '{title_ko} 문서 초안'\n"
        "authors: [coralstay]\n"
        f"license: {repo_license}\n"
        "status: draft\n"
        "created_date: '2026-12-19'\n"
        "updated_date: '2026-12-19'\n"
        "---\n\n"
        f"# {title_ko}\n\n"
        f"{STUB_MARKER}\n\n"
        "<!-- [왜] 이 문서가 필요한 배경과 문제를 적습니다. -->\n"
        "<!-- [동작] 구조·입출력·절차를 사실 기반으로 적습니다. -->\n"
        "<!-- [확인] 검증 명령과 통과 기준을 적습니다. -->\n"
        "<!-- [한계] 적용 경계와 미검증 사항을 적습니다. -->\n"
    )


def _format_role_links(
    roles: tuple[str, ...], documents: dict[str, str], group: str
) -> str:
    parts: list[str] = []
    for role in roles:
        meta = DOC_ROLES.get(role)
        if meta is None or meta.group != group:
            continue
        path = documents.get(role) or meta.default_path
        parts.append(f"[{meta.title_ko}]({path})")
    return " · ".join(parts) if parts else "(해당 문서 없음)"


def scaffold_repository_docs(
    repo_root: Path, manifest: DocsyncManifest, *, write_missing: bool = False
) -> tuple[str, list[dict[str, Any]]]:
    """Generate canonical 5-part README skeleton and optionally create missing doc stubs."""
    if not manifest.project_type:
        raise ValueError("scaffold requires schema_version 2 manifest with project_type")
    spec = get_project_type_spec(manifest.project_type)
    active_roles = tuple(
        role for role in spec.required_docs if role not in manifest.not_applicable
    )
    repo_name = manifest.repository.split("/", 1)[-1]
    design_links = _format_role_links(active_roles, manifest.documents, "design")
    evidence_links = _format_role_links(active_roles, manifest.documents, "evidence")
    lines = [
        f"# {repo_name}",
        "",
        f"- **소개**: {spec.title_ko} 역할을 1~2문장으로 적습니다.",
        "- **실측 · 특징**: 핵심 실측 수치와 적용 한계를 적습니다.",
        f"- **{spec.entrypoint_label}**: 설치·실행 또는 라이브 진입점 링크를 적습니다.",
        f"- **{spec.design_label}**: {design_links}",
        f"- **{spec.evidence_label}**: {evidence_links}",
        "",
    ]
    for heading in spec.required_h2_sections:
        lines.extend([f"## {heading}", "", ""])
    items: list[dict[str, Any]] = []
    for role in active_roles:
        meta = DOC_ROLES[role]
        rel_path = manifest.documents.get(role) or meta.default_path
        if is_blocked_relative_path(rel_path):
            continue
        target = resolve_under_root(repo_root, rel_path)
        exists = target.exists()
        created = False
        if write_missing and not exists and not rel_path.endswith("/"):
            created = _create_stub_exclusively(
                repo_root, rel_path, _render_stub_doc(role, meta.title_ko, manifest.repo_license)
            )
        items.append(
            {
                "role": role,
                "title": meta.title_ko,
                "path": rel_path,
                "exists": exists or created,
                "created": created,
            }
        )
    return "\n".join(lines), items
