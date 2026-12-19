# ---
# title: docsync_core-doc-matrix
# description: 프로젝트 유형(T1~T7)별 필수 문서 누락·미작성(스텁)·README 연결 교차 검증기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 저장소 유형마다 반드시 갖춰야 할 아키텍처·보안·참고자료·검증 문서가 누락되거나 빈 스텁으로
#   방치되고, 디스크에 작성한 문서가 README.md에서 링크 누락되는 문제를 결정론적으로 차단해야 한다.
# [동작] project_types 정본과 .docsync.json의 documents/not_applicable 매핑을 대조해 역할 누락·
#   경로 실존·실질 작성 여부(스텁 차단)·README 링크 연결을 4단계로 검증한다.
# [확인] tests/test_doc_matrix_and_format.py에서 7개 유형·스텁·미연결·경로 정규화 회귀 테스트로 검증한다.
# [한계] 문서의 물리적 존재·최소 구조·README 연결만 검증하며 본문 서술의 기술적 진위는 판정하지 않는다.

"""Deterministic project-type document completeness, stub, and README link verifier."""

from __future__ import annotations

import re
from pathlib import Path

from docsync_core.io_guard import is_blocked_relative_path, resolve_under_root, safe_read_text
from docsync_core.markdown_slots import split_frontmatter
from docsync_core.models import DocsyncManifest, Finding
from docsync_core.project_types import get_project_type_spec

STUB_MARKER = "<!-- docsync:stub -->"
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^#{1,6}\s+\S")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
STUB_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:TODO|TBD|WIP|작성\s*예정|<작성\s*필요>)\s*[:.]?\s*$",
    re.IGNORECASE,
)
LINK_TARGET_RE = re.compile(r"(?<!!)\[(?:!\[[^\]]*\]\([^)]+\)|[^\]]+)\]\(([^)\s]+)\)")
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
TEXT_DOC_EXTS = frozenset({".md", ".markdown", ".txt", ".rst"})


def normalize_doc_path(raw_path: str) -> str:
    """Normalize a relative repository path to canonical POSIX form without ./ or trailing /."""
    cleaned = raw_path.strip().replace("\\", "/")
    cleaned = cleaned.split("#", 1)[0].split("?", 1)[0]
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/")


def _collect_line_doc_links(raw_line: str, gh_prefix: re.Pattern[str]) -> list[str]:
    no_code = INLINE_CODE_RE.sub("", raw_line)
    links: list[str] = []
    for match in LINK_TARGET_RE.findall(no_code):
        raw_target = match.strip("<>")
        if raw_target.startswith(("#", "mailto:")):
            continue
        gh_match = gh_prefix.match(raw_target)
        if gh_match:
            links.append(normalize_doc_path(gh_match.group(1)))
        elif not raw_target.startswith(("http://", "https://")):
            links.append(normalize_doc_path(raw_target))
    return links


def extract_readme_doc_links(readme_text: str, repository: str) -> set[str]:
    """Extract normalized repository-internal document targets linked from README.md."""
    _, body, _ = split_frontmatter(readme_text)
    gh_prefix = re.compile(
        rf"^https?://github\.com/{re.escape(repository)}/(?:blob|tree)/[^/]+/(.+)$",
        re.IGNORECASE,
    )
    targets: set[str] = set()
    for raw_line in _strip_fenced_blocks(body):
        targets.update(_collect_line_doc_links(raw_line, gh_prefix))
    return targets


def _strip_fenced_blocks(text: str) -> list[str]:
    lines: list[str] = []
    fence_char = ""
    fence_len = 0
    for raw_line in text.splitlines():
        stripped = raw_line.rstrip()
        if not fence_char:
            fence = FENCE_RE.match(stripped)
            if fence:
                fence_char = fence.group(1)[0]
                fence_len = len(fence.group(1))
                continue
            lines.append(raw_line)
        elif re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", stripped):
            fence_char = ""
            fence_len = 0
    return lines


def _check_directory_has_docs(repo_root: Path, dir_path: Path, role: str, rel_path: str) -> list[Finding]:
    resolved_root = repo_root.resolve()
    for entry in sorted(dir_path.rglob("*")):
        if not entry.is_file() or entry.is_symlink():
            continue
        rel_entry = entry.relative_to(resolved_root).as_posix()
        if any(part.startswith(".") for part in Path(rel_entry).parts):
            continue
        if is_blocked_relative_path(rel_entry):
            continue
        return []
    return [
        Finding(
            code="DOC_STUB_OR_EMPTY",
            severity="ERROR",
            path=rel_path,
            line=1,
            message=f"Required document directory for role '{role}' contains no active files",
        )
    ]


def _check_markdown_authored(
    repo_root: Path, rel_path: str, role: str, min_doc_chars: int
) -> list[Finding]:
    raw_text = safe_read_text(repo_root, rel_path)
    _, body, _ = split_frontmatter(raw_text)
    raw_active = _strip_fenced_blocks(body)
    for line_number, raw_line in enumerate(raw_active, start=1):
        if STUB_MARKER in INLINE_CODE_RE.sub("", raw_line):
            return [
                Finding(
                    code="DOC_STUB_OR_EMPTY",
                    severity="ERROR",
                    path=rel_path,
                    line=line_number,
                    message=f"Unresolved docsync stub marker in required document for role '{role}'",
                )
            ]
    uncommented = HTML_COMMENT_RE.sub("", body)
    active_lines = _strip_fenced_blocks(uncommented)
    for line_number, line in enumerate(active_lines, start=1):
        if STUB_LINE_RE.match(line):
            return [
                Finding(
                    code="DOC_STUB_OR_EMPTY",
                    severity="ERROR",
                    path=rel_path,
                    line=line_number,
                    message=f"Unfinished stub placeholder found in document for role '{role}'",
                )
            ]
    has_heading = any(HEADING_RE.match(line.strip()) for line in active_lines)
    content_chars = sum(
        len(re.sub(r"\s+", "", line))
        for line in active_lines
        if line.strip() and not HEADING_RE.match(line.strip())
    )
    if not has_heading or content_chars < min_doc_chars:
        return [
            Finding(
                code="DOC_STUB_OR_EMPTY",
                severity="ERROR",
                path=rel_path,
                line=1,
                message=(
                    f"Document for role '{role}' lacks heading or body substance "
                    f"(heading={has_heading}, chars={content_chars}<{min_doc_chars})"
                ),
            )
        ]
    return []


def _check_single_document(
    repo_root: Path,
    role: str,
    rel_path: str,
    readme_links: set[str],
    min_doc_chars: int,
) -> list[Finding]:
    if is_blocked_relative_path(rel_path):
        return [
            Finding(
                code="DOC_PATH_BLOCKED",
                severity="ERROR",
                path=rel_path,
                line=1,
                message=f"Blocked path declared for document role '{role}'",
            )
        ]
    candidate = resolve_under_root(repo_root, rel_path)
    if candidate.is_symlink() or not candidate.exists():
        return [
            Finding(
                code="DOC_PATH_MISSING",
                severity="ERROR",
                path=rel_path,
                line=1,
                message=f"Required document path missing for role '{role}': {rel_path}",
            )
        ]
    findings: list[Finding] = []
    if candidate.is_dir():
        findings.extend(_check_directory_has_docs(repo_root, candidate, role, rel_path))
    elif candidate.suffix.lower() in TEXT_DOC_EXTS:
        findings.extend(_check_markdown_authored(repo_root, rel_path, role, min_doc_chars))
    norm = normalize_doc_path(rel_path)
    is_readme_self = norm.lower() == "readme.md"
    dir_readme_norm = f"{norm}/README.md" if candidate.is_dir() else ""
    if not is_readme_self and norm not in readme_links and dir_readme_norm not in readme_links:
        findings.append(
            Finding(
                code="DOC_UNLINKED_IN_README",
                severity="ERROR",
                path="README.md",
                line=1,
                message=f"Required document '{role}' ({rel_path}) is not linked in README.md",
            )
        )
    return findings


def _check_required_roles(manifest: DocsyncManifest, required_docs: tuple[str, ...]) -> list[Finding]:
    findings: list[Finding] = []
    for role in sorted(set(manifest.documents) & set(manifest.not_applicable)):
        findings.append(
            Finding(
                code="DOC_ROLE_CONFLICT",
                severity="ERROR",
                path=".docsync.json",
                line=1,
                message=f"Role '{role}' cannot be in both documents and not_applicable",
            )
        )
    for role, reason in sorted(manifest.not_applicable.items()):
        if len(reason.strip()) < 8:
            findings.append(
                Finding(
                    code="DOC_NA_REASON_TOO_SHORT",
                    severity="ERROR",
                    path=".docsync.json",
                    line=1,
                    message=f"not_applicable reason for '{role}' must be at least 8 characters",
                )
            )
    for role in required_docs:
        if role not in manifest.documents and role not in manifest.not_applicable:
            findings.append(
                Finding(
                    code="DOC_ROLE_MISSING",
                    severity="ERROR",
                    path=".docsync.json",
                    line=1,
                    message=(
                        f"Missing required document role '{role}' for project_type "
                        f"'{manifest.project_type}'"
                    ),
                )
            )
    return findings


def verify_document_matrix(
    repo_root: Path, manifest: DocsyncManifest, readme_text: str
) -> list[Finding]:
    """Verify project-type required documents exist, are authored, and are linked in README."""
    if not manifest.project_type:
        return []
    spec = get_project_type_spec(manifest.project_type)
    findings = _check_required_roles(manifest, spec.required_docs)
    readme_links = extract_readme_doc_links(readme_text, manifest.repository)
    min_chars = manifest.readme_format.min_doc_chars
    for role, rel_path in sorted(manifest.documents.items()):
        findings.extend(_check_single_document(repo_root, role, rel_path, readme_links, min_chars))
    return findings
