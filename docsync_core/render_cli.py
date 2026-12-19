# ---
# title: docsync_core-render-cli
# description: CLI-01~CLI-09 규약 준수 출력 렌더러(6키 cli-envelope.v1 JSON·NDJSON·평문 및 닫힌 파이프 141 처리)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] ~/githubs/bin 통합 명령은 cli-audit(CLI-06·CLI-07·CLI-09)에 따라 6키 JSON 봉투,
#   스트리밍 NDJSON, NO_COLOR 평문, 그리고 SIGPIPE(141) 무오류 종료를 반드시 지켜야 한다.
# [동작] 도메인 판정·요약·항목 목록을 text/json/ndjson 형식으로 출력하고 BrokenPipeError 시
#   표준출력을 /dev/null로 안전 전환하는 헬퍼를 제공한다.
# [확인] tests/test_cli_contract.py 및 cli-audit --strict --help-contract --broken-pipe로 검증한다.
# [한계] ANSI 색상을 전혀 출력하지 않아 NO_COLOR 환경에서 항상 순수 평문을 보장한다.

"""CLI output renderers complying with cli-envelope.v1 and CLI-01..CLI-09."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from docsync_core import SCHEMA_VERSION


def build_envelope(
    command_name: str,
    verdict: str,
    summary: dict[str, Any],
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build canonical 6-key RFC 8259 cli-envelope.v1 payload."""
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "docsync",
        "command": command_name,
        "verdict": verdict,
        "summary": summary,
        "items": items,
    }


def _format_text_item(item: dict[str, Any]) -> str:
    code = item.get("code") or item.get("status") or item.get("name") or "item"
    path = item.get("path") or item.get("source") or item.get("output") or ""
    message = item.get("message") or item.get("destination") or ""
    detail = f"{path}: {message}".strip(": ")
    return f"  - [{code}] {detail}\n"


def emit_output(
    output_format: str,
    command_name: str,
    verdict: str,
    summary: dict[str, Any],
    items: list[dict[str, Any]],
) -> None:
    """Emit command results in text, json (6-key envelope), or ndjson format."""
    if output_format == "json":
        envelope = build_envelope(command_name, verdict, summary, items)
        sys.stdout.write(json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        sys.stdout.flush()
        return
    if output_format == "ndjson":
        for item in items:
            record = {
                "schema_version": SCHEMA_VERSION,
                "tool": "docsync",
                "command": command_name,
                "verdict": verdict,
                "record": item,
            }
            sys.stdout.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            sys.stdout.flush()
        return
    sys.stdout.write(f"[docsync {command_name}] verdict={verdict}\n")
    for key, value in sorted(summary.items()):
        sys.stdout.write(f"  {key}: {value}\n")
    for item in items:
        sys.stdout.write(_format_text_item(item))
    sys.stdout.flush()


def silence_broken_pipe() -> None:
    """Redirect stdout file descriptor to /dev/null to avoid shutdown BrokenPipeError."""
    try:
        null_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null_fd, sys.stdout.fileno())
        finally:
            os.close(null_fd)
    except (OSError, ValueError, AttributeError):
        pass
