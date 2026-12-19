# ---
# title: docsync_core-redaction
# description: L0 공개 산출물 정화(로컬 경로·호스트명·토큰·이메일 마스킹), 마크다운·YAML 이스케이프 및 커밋 전 유출 검사기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 기존 raw 아티팩트에 로컬 macOS 호스트명(M1PRO-13.local), GitHub 러너 절대 경로(/home/runner/work/...),
#   Java 스택트레이스가 공개 유출된 사례를 원천 차단하고, 하위 저장소 데이터를 허브 마크다운에 삽입할 때
#   마크다운·HTML·YAML 인젝션을 방어해야 한다.
# [동작] 문자열·JSON 트리 재귀 정화, 커밋 전 유출 탐지(find_egress_leaks), 마크다운 셀 이스케이프,
#   YAML 단일 줄 스칼라 검증 함수를 제공한다.
# [확인] tests/test_io_guard_and_security.py로 모든 유출·인젝션 패턴 차단 여부를 검증한다.
# [한계] 정규식 패턴 기반 유출 탐지이므로 비정형 자연어에 섞인 비밀 문구는 gitleaks와 병행 검증한다.

"""Public artifact sanitization, egress leak detection, and Markdown/YAML escaping."""

from __future__ import annotations

import re
from typing import Any

from docsync_core.models import Finding

SANITIZE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"/Users/[A-Za-z0-9._-]+/"), "<HOME>/"),
    (re.compile(r"/home/runner/work/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/"), ""),
    (re.compile(r"/home/runner/\.[A-Za-z0-9_.-]+/[^\s\"'<>)]+"), "<RUNNER_CACHE>"),
    (re.compile(r"\b[A-Za-z0-9_-]+\.local\b"), "<LOCAL_HOST>"),
    (re.compile(r"\bya29\.[0-9A-Za-z\-_]{16,}\b"), "<REDACTED_GCP_TOKEN>"),
    (re.compile(r"\b1//[0-9A-Za-z\-_]{16,}\b"), "<REDACTED_OAUTH_REFRESH>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GH_PAT>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"([?&](?:key|token|api_key|sig|secret)=)[^&\s\"']+"), r"\1<REDACTED>"),
)

EGRESS_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("LEAK_HOME_PATH", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("LEAK_RUNNER_PATH", re.compile(r"/home/runner/work/")),
    ("LEAK_LOCAL_HOST", re.compile(r"\b[A-Za-z0-9_-]+\.local\b")),
    ("LEAK_GCP_TOKEN", re.compile(r"\bya29\.[0-9A-Za-z\-_]{16,}\b")),
    ("LEAK_OAUTH_REFRESH", re.compile(r"\b1//[0-9A-Za-z\-_]{16,}\b")),
    ("LEAK_GH_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("LEAK_GH_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("LEAK_AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("LEAK_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MARKDOWN_SPECIAL_RE = re.compile(r"([\\|`\[\]()<>&])")


def sanitize_public_text(text: str) -> str:
    """Redact local paths, hostnames, and credential tokens from public text."""
    cleaned = CONTROL_CHARS_RE.sub("", text)
    for pattern, replacement in SANITIZE_RULES:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def sanitize_json_value(value: Any, *, max_depth: int = 32, depth: int = 0) -> Any:
    """Recursively sanitize strings inside a JSON-compatible data structure."""
    if depth > max_depth:
        raise ValueError(f"Sanitization depth limit exceeded ({max_depth})")
    if isinstance(value, str):
        return sanitize_public_text(value)
    if isinstance(value, list):
        return [sanitize_json_value(item, max_depth=max_depth, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        return {
            str(key): sanitize_json_value(item, max_depth=max_depth, depth=depth + 1)
            for key, item in value.items()
        }
    return value


def find_egress_leaks(text: str, source_path: str) -> list[Finding]:
    """Detect residual local paths, hostnames, or secrets in public output text."""
    findings: list[Finding] = []
    for line_number, line_text in enumerate(text.splitlines(), start=1):
        for code, pattern in EGRESS_LEAK_PATTERNS:
            if pattern.search(line_text):
                findings.append(
                    Finding(
                        code=code,
                        severity="ERROR",
                        path=source_path,
                        line=line_number,
                        message=f"Potential sensitive artifact leak detected ({code})",
                    )
                )
    return findings


def escape_markdown_cell(text: str) -> str:
    """Escape arbitrary text for safe single-line Markdown table rendering."""
    single_line = CONTROL_CHARS_RE.sub("", text).replace("\r", " ").replace("\n", " ").strip()
    return MARKDOWN_SPECIAL_RE.sub(r"\\\1", single_line)


def validate_single_line_yaml_scalar(value: str, field_name: str) -> str:
    """Ensure a YAML frontmatter scalar cannot break out onto a new line."""
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError(f"Multiline or NUL character forbidden in YAML field: {field_name}")
    stripped = value.strip()
    if stripped == "---":
        raise ValueError(f"YAML frontmatter breakout token forbidden in field: {field_name}")
    return stripped
