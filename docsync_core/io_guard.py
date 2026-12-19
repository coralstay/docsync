# ---
# title: docsync_core-io-guard
# description: L0 보안 입출력 커널(O_NOFOLLOW·심볼릭 링크 탈출·*.bak/.legacy/비밀 파일 차단·안전 XML/JSON 파서·원자적 쓰기)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 다중 저장소 문서를 읽고 쓸 때 경로 탈출(../), 심볼릭 링크 실체화, *.bak/.legacy/비밀 파일(.env·credentials.json·
#   token.json·local/·0600) 유출, XML 엔티티 확장·중복 JSON 키 공격을 L0 단일 관문에서 원천 차단해야 한다.
# [동작] 모든 파일 읽기를 O_NOFOLLOW + S_ISREG + 크기 제한 + 경로 봉쇄로 강제하고, XML DOCTYPE/ENTITY 거부 파서,
#   중복 키·깊이 제한 JSON 로더, 임시 파일 교체 기반 원자적 쓰기를 제공한다.
# [확인] tests/test_io_guard_and_security.py의 적대적 단위 테스트로 검증한다.
# [한계] POSIX 파일시스템(macOS/Linux)의 O_NOFOLLOW와 파일 모드 비트를 기준으로 보호한다.

"""Security-hardened L0 file I/O, JSON, and XML parsing primitives."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import stat
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

MAX_DEFAULT_FILE_BYTES = 5_000_000
MAX_DEFAULT_JSON_DEPTH = 32
MAX_DEFAULT_XML_ELEMENTS = 200_000
MAX_DEFAULT_XML_DEPTH = 64

BLOCKED_DIR_NAMES = frozenset(
    {".git", ".ssh", ".gnupg", ".aws", ".kube", ".legacy", "local"}
)
BLOCKED_EXACT_FILENAMES = frozenset(
    {
        ".env",
        "credentials.json",
        "token.json",
        ".quality-gates-baseline.json",
    }
)
BLOCKED_SUFFIXES = (".bak", ".legacy", ".pem", ".key", ".p12", ".pfx")
SAFE_SINGLE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
JACOCO_SAFE_DOCTYPE_RE = re.compile(
    rb'<!DOCTYPE\s+report\s+PUBLIC\s+"-//JACOCO//DTD Report 1\.[01]//EN"\s+"report\.dtd"\s*>'
)
XML_FORBIDDEN_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class SecurityGuardError(ValueError):
    """Raised when a path, file, JSON, or XML input violates security invariants."""


def sha256_bytes(payload: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(payload).hexdigest()


def canonical_json_text(payload: Any) -> str:
    """Serialize JSON deterministically with sorted keys and trailing newline."""
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def is_safe_single_filename(filename: str) -> bool:
    """Return True only for a single safe filename without traversal characters."""
    if not filename or filename in {".", ".."}:
        return False
    if "/" in filename or "\\" in filename or "\x00" in filename:
        return False
    return bool(SAFE_SINGLE_FILENAME_RE.match(filename))


def _is_blocked_segment(segment: str, *, allow_legacy: bool) -> bool:
    lower = segment.lower()
    if lower in BLOCKED_DIR_NAMES:
        return not (allow_legacy and lower == ".legacy")
    if lower.startswith(".env") and lower != ".env.example":
        return True
    if lower in BLOCKED_EXACT_FILENAMES or ".bak." in lower:
        return True
    matched_suffix = any(lower.endswith(suffix) for suffix in BLOCKED_SUFFIXES)
    return matched_suffix and not (allow_legacy and lower.endswith(".legacy"))


def is_blocked_relative_path(relative_path: str, *, allow_legacy: bool = False) -> bool:
    """Return True if any segment matches quarantined, legacy, or secret paths."""
    normalized = relative_path.replace("\\", "/")
    if "\x00" in normalized:
        return True
    parts = [segment for segment in normalized.split("/") if segment]
    return any(_is_blocked_segment(segment, allow_legacy=allow_legacy) for segment in parts)


def has_symlink_under_root(repo_root: Path, target_path: Path) -> bool:
    """Check every path segment from repo_root down to target_path for symlinks."""
    resolved_root = repo_root.resolve()
    try:
        relative = target_path.relative_to(resolved_root)
    except ValueError:
        return True
    current = resolved_root
    for segment in relative.parts:
        current = current / segment
        if current.is_symlink():
            return True
    return False


def resolve_under_root(
    repo_root: Path,
    relative_path: str,
    *,
    allow_legacy: bool = False,
) -> Path:
    """Validate and resolve a repo-relative path strictly inside repo_root."""
    if not relative_path or "\x00" in relative_path:
        raise SecurityGuardError("Empty or NUL-containing path rejected")
    if Path(relative_path).is_absolute():
        raise SecurityGuardError(f"Absolute path rejected: {relative_path}")
    if is_blocked_relative_path(relative_path, allow_legacy=allow_legacy):
        raise SecurityGuardError(f"Blocked or quarantined path rejected: {relative_path}")
    resolved_root = repo_root.resolve()
    candidate = resolved_root / relative_path
    if ".." in Path(relative_path).parts:
        raise SecurityGuardError(f"Parent traversal rejected: {relative_path}")
    if has_symlink_under_root(resolved_root, candidate):
        raise SecurityGuardError(f"Symlink component rejected: {relative_path}")
    resolved_candidate = candidate.resolve()
    if resolved_candidate != resolved_root and resolved_root not in resolved_candidate.parents:
        raise SecurityGuardError(f"Path escapes repository root: {relative_path}")
    return resolved_candidate


def _open_nofollow_fd(target_path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    return os.open(str(target_path), flags)


def safe_read_bytes(
    repo_root: Path,
    relative_path: str,
    *,
    max_bytes: int = MAX_DEFAULT_FILE_BYTES,
    allow_legacy: bool = False,
) -> bytes:
    """Read a regular non-symlink, non-secret file safely with size cap."""
    target_path = resolve_under_root(repo_root, relative_path, allow_legacy=allow_legacy)
    descriptor = _open_nofollow_fd(target_path)
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise SecurityGuardError(f"Non-regular file rejected: {relative_path}")
        if (file_stat.st_mode & 0o077) == 0:
            raise SecurityGuardError(f"Owner-only 0600 file rejected: {relative_path}")
        if file_stat.st_size > max_bytes:
            raise SecurityGuardError(f"File exceeds size limit ({max_bytes}B): {relative_path}")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            payload = stream.read(max_bytes + 1)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(payload) > max_bytes:
        raise SecurityGuardError(f"File grew past size limit ({max_bytes}B): {relative_path}")
    return payload


def safe_read_text(
    repo_root: Path,
    relative_path: str,
    *,
    max_bytes: int = MAX_DEFAULT_FILE_BYTES,
    allow_legacy: bool = False,
) -> str:
    """Read a UTF-8 text file safely under repo_root."""
    payload = safe_read_bytes(
        repo_root, relative_path, max_bytes=max_bytes, allow_legacy=allow_legacy
    )
    return payload.decode("utf-8")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for key, value in pairs:
        if key in mapping:
            raise SecurityGuardError(f"Duplicate JSON key rejected: {key}")
        mapping[key] = value
    return mapping


def _verify_json_depth(value: Any, max_depth: int, current_depth: int = 0) -> None:
    if current_depth > max_depth:
        raise SecurityGuardError(f"JSON nesting depth exceeds limit ({max_depth})")
    if isinstance(value, dict):
        for child in value.values():
            _verify_json_depth(child, max_depth, current_depth + 1)
    elif isinstance(value, list):
        for child in value:
            _verify_json_depth(child, max_depth, current_depth + 1)


def safe_load_json_text(text: str, *, max_depth: int = MAX_DEFAULT_JSON_DEPTH) -> Any:
    """Parse JSON text rejecting duplicate keys and excessive nesting depth."""
    parsed = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    _verify_json_depth(parsed, max_depth)
    return parsed


def safe_load_json(
    repo_root: Path,
    relative_path: str,
    *,
    max_bytes: int = MAX_DEFAULT_FILE_BYTES,
    max_depth: int = MAX_DEFAULT_JSON_DEPTH,
) -> Any:
    """Load and validate a JSON file safely under repo_root."""
    text = safe_read_text(repo_root, relative_path, max_bytes=max_bytes)
    return safe_load_json_text(text, max_depth=max_depth)


def safe_parse_xml_bytes(
    payload: bytes,
    *,
    max_elements: int = MAX_DEFAULT_XML_ELEMENTS,
    max_depth: int = MAX_DEFAULT_XML_DEPTH,
) -> ET.Element:
    """Parse XML bytes while blocking DOCTYPE/ENTITY and bounding depth/elements."""
    sanitized = JACOCO_SAFE_DOCTYPE_RE.sub(b"", payload, count=1)
    if XML_FORBIDDEN_DECL_RE.search(sanitized):
        raise SecurityGuardError("XML DOCTYPE/ENTITY declarations are forbidden")
    depth = 0
    element_count = 0
    root_element: ET.Element | None = None
    iterator = ET.iterparse(io.BytesIO(sanitized), events=("start", "end"))
    for event_name, element in iterator:
        if event_name == "start":
            depth += 1
            element_count += 1
            if root_element is None:
                root_element = element
            if depth > max_depth:
                raise SecurityGuardError(f"XML nesting exceeds max depth ({max_depth})")
            if element_count > max_elements:
                raise SecurityGuardError(f"XML element count exceeds limit ({max_elements})")
        else:
            depth -= 1
    if root_element is None:
        raise SecurityGuardError("XML document contains no root element")
    return root_element


def safe_parse_xml(
    repo_root: Path,
    relative_path: str,
    *,
    max_bytes: int = MAX_DEFAULT_FILE_BYTES,
) -> ET.Element:
    """Read and safely parse an XML file under repo_root."""
    payload = safe_read_bytes(repo_root, relative_path, max_bytes=max_bytes)
    return safe_parse_xml_bytes(payload)


def atomic_write_text(
    repo_root: Path,
    relative_path: str,
    content: str,
    *,
    allow_legacy: bool = False,
) -> Path:
    """Atomically write UTF-8 content inside repo_root without following symlinks."""
    target_path = resolve_under_root(repo_root, relative_path, allow_legacy=allow_legacy)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if has_symlink_under_root(repo_root.resolve(), target_path):
        raise SecurityGuardError(f"Symlink appeared before write: {relative_path}")
    nonce = secrets.token_hex(6)
    staging_path = target_path.parent / f".{target_path.name}.docsync-{nonce}"
    descriptor = os.open(
        str(staging_path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o644,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            descriptor = -1
            stream.write(content)
            stream.flush()
        os.replace(str(staging_path), str(target_path))
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        if staging_path.exists():
            staging_path.unlink()
        raise
    return target_path
