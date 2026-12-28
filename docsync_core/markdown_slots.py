# ---
# title: docsync_core-markdown-slots
# description: L2 CommonMark 코드 펜스·인라인 코드 인지 마커 슬롯 상태 머신(블록·인라인 주입 및 YAML 머리말 불간섭 검증)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-28'
# ---
# [왜] 단순 정규식 치환은 코드 펜스 안의 예시 마커를 덮어쓰고, 백틱 안 인라인 주석을 깨뜨리며,
#   YAML frontmatter의 updated_date와 충돌해 source-header B8 데드락을 유발한다.
# [동작] CommonMark 펜스·인라인 코드 스팬·Git 충돌 마커를 인지하는 줄 단위 상태 머신으로
#   블록(<!-- docsync:start id="..." -->)과 인라인(<!-- ds:id -->) 슬롯만 멱등 치환·검증한다.
# [확인] tests/test_slots_and_claim_lint.py에서 펜스·중첩·미닫힘·표·frontmatter 불간섭을 검증한다.
# [한계] 인라인 슬롯 내부에는 줄바꿈 문자를 허용하지 않으며 백틱 코드 스팬 바깥에 배치해야 한다.

"""CommonMark-aware Markdown marker-slot injector and verifier."""

from __future__ import annotations

import re
from typing import Any

from docsync_core.facts import render_template_from_facts
from docsync_core.models import Finding, SlotBinding

BLOCK_START_RE = re.compile(r'^\s*<!--\s*docsync:start\s+id="([a-z0-9_.-]+)"\s*-->\s*$')
BLOCK_END_RE = re.compile(r'^\s*<!--\s*docsync:end\s+id="([a-z0-9_.-]+)"\s*-->\s*$')
INLINE_SLOT_RE = re.compile(r"<!--\s*ds:([a-z0-9_.-]+)\s*-->(.*?)<!--\s*/ds:([a-z0-9_.-]+)\s*-->")
INLINE_OPEN_RE = re.compile(r"<!--\s*ds:([a-z0-9_.-]+)\s*-->")
MARKER_INJECT_RE = re.compile(r"<!--\s*(?:docsync:|/?ds:)")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CONFLICT_MARKER_RE = re.compile(r"^(?:<<<<<<<|=======|>>>>>>>)(?:\s|$)")


def split_frontmatter(text: str) -> tuple[str, str, int]:
    """Split optional line-1 YAML frontmatter without mutating it."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return "", text, 0
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            frontmatter = "".join(lines[: index + 1])
            body = "".join(lines[index + 1 :])
            return frontmatter, body, index + 1
    return "", text, 0


def _update_fence_state(
    line: str, fence_char: str, fence_len: int
) -> tuple[str, int, bool]:
    stripped = line.rstrip("\r\n")
    if not fence_char:
        match = FENCE_OPEN_RE.match(stripped)
        if match:
            token = match.group(1)
            return token[0], len(token), True
        return "", 0, False
    close_pattern = re.compile(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$")
    if close_pattern.match(stripped):
        return "", 0, True
    return fence_char, fence_len, False


def _has_unbalanced_fences(payload: str) -> bool:
    fence_char = ""
    fence_len = 0
    for line in payload.splitlines():
        fence_char, fence_len, _ = _update_fence_state(line, fence_char, fence_len)
    return bool(fence_char)


def _validate_payload(slot_id: str, kind: str, payload: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    if MARKER_INJECT_RE.search(payload):
        findings.append(
            Finding("SLOT_MARKER_INJECTION", "ERROR", file_path, 1, f"Nested marker in {slot_id}")
        )
    if kind == "inline" and ("\n" in payload or "\r" in payload):
        findings.append(
            Finding("SLOT_INLINE_NEWLINE", "ERROR", file_path, 1, f"Newline in inline {slot_id}")
        )
    if _has_unbalanced_fences(payload):
        findings.append(
            Finding("SLOT_UNBALANCED_FENCE", "ERROR", file_path, 1, f"Unbalanced fence in {slot_id}")
        )
    return findings


def _code_span_ranges(line: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    cursor = 0
    length = len(line)
    while cursor < length:
        if line[cursor] != "`":
            cursor += 1
            continue
        start = cursor
        while cursor < length and line[cursor] == "`":
            cursor += 1
        tick_len = cursor - start
        closing = line.find("`" * tick_len, cursor)
        if closing != -1:
            ranges.append((start, closing + tick_len))
            cursor = closing + tick_len
        else:
            cursor = start + tick_len
    return ranges


def _inside_ranges(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
    for left, right in ranges:
        if start >= left and end <= right:
            return True
    return False


def _replace_inline_slots_in_line(
    line: str,
    line_number: int,
    file_path: str,
    inline_map: dict[str, str],
    seen_inlines: set[str],
) -> tuple[str, list[Finding]]:
    findings: list[Finding] = []
    spans = _code_span_ranges(line)
    is_table_row = line.lstrip().startswith("|")
    pieces: list[str] = []
    matched_starts: set[int] = set()
    cursor = 0
    for match in INLINE_SLOT_RE.finditer(line):
        if _inside_ranges(match.start(), match.end(), spans):
            continue
        matched_starts.add(match.start())
        open_id, _, close_id = match.group(1), match.group(2), match.group(3)
        if open_id != close_id:
            findings.append(
                Finding(
                    "SLOT_INLINE_MISMATCH",
                    "ERROR",
                    file_path,
                    line_number,
                    f"Inline slot mismatch: {open_id} vs {close_id}",
                )
            )
            continue
        if open_id not in inline_map:
            findings.append(
                Finding(
                    "SLOT_UNDECLARED",
                    "ERROR",
                    file_path,
                    line_number,
                    f"Undeclared inline slot: {open_id}",
                )
            )
            continue
        seen_inlines.add(open_id)
        rendered = inline_map[open_id]
        if is_table_row:
            rendered = rendered.replace("|", r"\|")
        pieces.append(line[cursor : match.start()])
        pieces.append(f"<!-- ds:{open_id} -->{rendered}<!-- /ds:{open_id} -->")
        cursor = match.end()
    for open_match in INLINE_OPEN_RE.finditer(line):
        if open_match.start() not in matched_starts and not _inside_ranges(
            open_match.start(), open_match.end(), spans
        ):
            findings.append(
                Finding("SLOT_UNCLOSED", "ERROR", file_path, line_number, open_match.group(1))
            )
    pieces.append(line[cursor:])
    return "".join(pieces), findings


def _render_bindings(
    bindings: tuple[SlotBinding, ...],
    facts: dict[str, Any],
    file_path: str,
) -> tuple[dict[str, str], dict[str, str], list[Finding]]:
    block_map: dict[str, str] = {}
    inline_map: dict[str, str] = {}
    findings: list[Finding] = []
    for binding in bindings:
        try:
            rendered = render_template_from_facts(binding.template, facts)
        except (KeyError, ValueError) as error:
            findings.append(Finding("SLOT_MISSING_FACT", "ERROR", file_path, 1, str(error)))
            continue
        findings.extend(_validate_payload(binding.slot_id, binding.kind, rendered, file_path))
        if binding.kind == "inline":
            inline_map[binding.slot_id] = rendered
        else:
            block_map[binding.slot_id] = rendered
    return block_map, inline_map, findings


def _handle_block_start(
    slot_id: str,
    raw_line: str,
    line_number: int,
    active_block: str | None,
    seen_blocks: set[str],
    block_map: dict[str, str],
    file_path: str,
) -> tuple[str | None, list[str], list[Finding]]:
    if active_block is not None:
        return active_block, [], [Finding("SLOT_NESTED", "ERROR", file_path, line_number, slot_id)]
    if slot_id in seen_blocks:
        return active_block, [], [Finding("SLOT_DUPLICATE", "ERROR", file_path, line_number, slot_id)]
    if slot_id not in block_map:
        return active_block, [], [Finding("SLOT_UNDECLARED", "ERROR", file_path, line_number, slot_id)]
    seen_blocks.add(slot_id)
    payload = block_map[slot_id]
    payload_line = payload if payload.endswith("\n") else payload + "\n"
    return slot_id, [raw_line, payload_line], []


def _required_slot_sets(bindings: tuple[SlotBinding, ...]) -> tuple[set[str], set[str]]:
    required_blocks: set[str] = set()
    required_inlines: set[str] = set()
    for binding in bindings:
        if not binding.required:
            continue
        if binding.kind == "inline":
            required_inlines.add(binding.slot_id)
        else:
            required_blocks.add(binding.slot_id)
    return required_blocks, required_inlines


def _collect_missing_slots(
    bindings: tuple[SlotBinding, ...],
    seen_blocks: set[str],
    seen_inlines: set[str],
    file_path: str,
) -> list[Finding]:
    required_blocks, required_inlines = _required_slot_sets(bindings)
    missing = sorted(required_blocks - seen_blocks) + sorted(required_inlines - seen_inlines)
    return [
        Finding("SLOT_MISSING", "ERROR", file_path, 1, f"Declared slot missing from document: {sid}")
        for sid in missing
    ]


def apply_slots_to_text(
    document_text: str,
    bindings: tuple[SlotBinding, ...],
    facts: dict[str, Any],
    file_path: str,
) -> tuple[str, list[Finding]]:
    """Synchronize declared block and inline slots while preserving YAML frontmatter."""
    frontmatter, body, offset_lines = split_frontmatter(document_text)
    block_map, inline_map, findings = _render_bindings(bindings, facts, file_path)
    if findings:
        return document_text, findings
    output_lines: list[str] = []
    fence_char = ""
    fence_len = 0
    active_block: str | None = None
    seen_blocks: set[str] = set()
    seen_inlines: set[str] = set()
    body_lines = body.splitlines(keepends=True)
    for index, raw_line in enumerate(body_lines, start=offset_lines + 1):
        if CONFLICT_MARKER_RE.match(raw_line):
            findings.append(Finding("GIT_CONFLICT_MARKER", "ERROR", file_path, index, "Merge conflict"))
        fence_char, fence_len, toggled = _update_fence_state(raw_line, fence_char, fence_len)
        if toggled or fence_char:
            if active_block is None:
                output_lines.append(raw_line)
            continue
        start_match = BLOCK_START_RE.match(raw_line)
        if start_match:
            active_block, emitted, start_findings = _handle_block_start(
                start_match.group(1), raw_line, index, active_block, seen_blocks, block_map, file_path
            )
            output_lines.extend(emitted)
            findings.extend(start_findings)
            continue
        end_match = BLOCK_END_RE.match(raw_line)
        if end_match:
            end_id = end_match.group(1)
            if active_block != end_id:
                findings.append(Finding("SLOT_UNMATCHED_END", "ERROR", file_path, index, end_id))
            else:
                active_block = None
                output_lines.append(raw_line)
            continue
        if active_block is not None:
            continue
        updated_line, inline_findings = _replace_inline_slots_in_line(
            raw_line, index, file_path, inline_map, seen_inlines
        )
        findings.extend(inline_findings)
        output_lines.append(updated_line)
    if active_block is not None:
        findings.append(
            Finding("SLOT_UNCLOSED", "ERROR", file_path, offset_lines + len(body_lines), active_block)
        )
    findings.extend(_collect_missing_slots(bindings, seen_blocks, seen_inlines, file_path))
    return frontmatter + "".join(output_lines), findings


def check_slots_drift(
    document_text: str,
    bindings: tuple[SlotBinding, ...],
    facts: dict[str, Any],
    file_path: str,
) -> list[Finding]:
    """Check slot structure and drift while ignoring YAML frontmatter updated_date."""
    synced, findings = apply_slots_to_text(document_text, bindings, facts, file_path)
    if findings:
        return findings
    _, current_body, _ = split_frontmatter(document_text)
    _, synced_body, _ = split_frontmatter(synced)
    if current_body != synced_body:
        return [
            Finding(
                "SLOT_OUT_OF_SYNC",
                "ERROR",
                file_path,
                1,
                "Markdown marker slot content is out of sync with facts.v1.json",
            )
        ]
    second_pass, second_findings = apply_slots_to_text(synced, bindings, facts, file_path)
    if second_findings or second_pass != synced:
        return [
            Finding(
                "SLOT_NON_IDEMPOTENT",
                "ERROR",
                file_path,
                1,
                "Slot rendering failed byte-for-byte idempotence check",
            )
        ]
    return []
