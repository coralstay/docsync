# ---
# title: docsync_core-parsers-tracked
# description: 범용 선언형 추적 수치 원장(tracked_values_json) 및 임의 스냅샷 JSON 스칼라(json_scalars) 오프라인 결정론 파서
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-28'
# updated_date: '2026-12-28'
# ---
# [왜] 테스트·커버리지 원시 파일 외에 저장소마다 발생하는 일반 가변 수치(기술 스택 수, 도구 수, 외부 스냅샷 지표 등)를
#   저장소별 전용 스크립트 없이 docsync 단일 사실 원장(facts.v1.json)과 <!-- ds:id --> 슬롯으로 통합 추적해야 한다.
# [동작] tracked-values.v1.json과 일반 JSON 스냅샷을 안전 읽기 후 스칼라 값만 결정론적으로 정규화해
#   SHA-256 증거와 함께 ParsedCollectorResult로 반환한다.
# [확인] tests/test_tracked_and_number_audit.py 및 Python 3.9/3.14 unittest로 검증한다.
# [한계] 오프라인 결정론을 위해 벽시계(date.today)를 facts.v1.json에 넣지 않으며, max_age_days 만료 판정은 감사 단계에서 수행한다.

"""Offline deterministic parsers for declarative tracked-value ledgers and generic JSON scalars."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from docsync_core.io_guard import safe_load_json, safe_read_bytes, sha256_bytes
from docsync_core.models import CollectorSpec, ParsedCollectorResult

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
MAX_SCALAR_DEPTH = 6


def _is_scalar(value: Any) -> bool:
    return isinstance(value, (int, float, str, bool))


def _insert_nested_path(target: dict[str, Any], dotted_key: str, leaf_value: Any) -> None:
    segments = dotted_key.split(".")
    cursor = target
    for segment in segments[:-1]:
        if not SEGMENT_RE.match(segment):
            raise ValueError(f"Invalid tracked value key segment: {dotted_key}")
        existing = cursor.get(segment)
        if existing is None:
            existing = {}
            cursor[segment] = existing
        elif not isinstance(existing, dict):
            raise ValueError(f"Conflicting key prefix in tracked values: {dotted_key}")
        cursor = existing
    final_segment = segments[-1]
    if not SEGMENT_RE.match(final_segment):
        raise ValueError(f"Invalid tracked value key segment: {dotted_key}")
    if final_segment in cursor:
        raise ValueError(f"Duplicate or conflicting tracked value key: {dotted_key}")
    cursor[final_segment] = leaf_value


def _extract_tracked_fields(entry_id: str, entry_spec: Any) -> dict[str, Any]:
    if not isinstance(entry_spec, dict):
        raise ValueError(f"Tracked entry must be an object: {entry_id}")
    verified_date = entry_spec.get("last_verified_date")
    if verified_date is not None and (
        not isinstance(verified_date, str) or not ISO_DATE_RE.match(verified_date)
    ):
        raise ValueError(f"Invalid last_verified_date in {entry_id}: {verified_date!r}")
    raw_fields = entry_spec.get("fields")
    if raw_fields is None and "value" in entry_spec:
        raw_fields = {"value": entry_spec["value"]}
    if not isinstance(raw_fields, dict) or not raw_fields:
        raise ValueError(f"Tracked entry requires non-empty 'fields' or scalar 'value': {entry_id}")
    normalized: dict[str, Any] = {}
    for field_name, field_value in sorted(raw_fields.items()):
        field_key = str(field_name)
        if not SEGMENT_RE.match(field_key) or not _is_scalar(field_value):
            raise ValueError(f"Tracked field must be scalar ({entry_id}.{field_key})")
        normalized[field_key] = field_value
    return normalized


def parse_tracked_values_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse a declarative tracked-values.v1.json ledger deterministically."""
    raw_bytes = safe_read_bytes(repo_root, spec.raw_path)
    data = safe_load_json(repo_root, spec.raw_path)
    if not isinstance(data, dict):
        raise ValueError(f"Tracked values JSON must be an object: {spec.raw_path}")
    version = data.get("schema_version")
    if type(version) is not int or version != 1:
        raise ValueError(f"Tracked values schema_version must be integer 1: {spec.raw_path}")
    raw_values = data.get("values")
    if not isinstance(raw_values, dict):
        raise ValueError(f"Tracked values 'values' must be an object: {spec.raw_path}")
    nested_values: dict[str, Any] = {}
    for entry_id, entry_spec in sorted(raw_values.items()):
        normalized_fields = _extract_tracked_fields(str(entry_id), entry_spec)
        _insert_nested_path(nested_values, str(entry_id), normalized_fields)
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="tracked_values.v1",
        title=spec.title,
        status="PASS",
        metrics={
            "entry_count": len(raw_values),
            "values": nested_values,
        },
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(raw_bytes),
    )


def _extract_scalars_recursive(source: dict[str, Any], depth: int) -> tuple[dict[str, Any], int]:
    if depth > MAX_SCALAR_DEPTH:
        return {}, 0
    extracted: dict[str, Any] = {}
    scalar_count = 0
    for raw_key, raw_value in sorted(source.items()):
        key_name = str(raw_key)
        if not SEGMENT_RE.match(key_name):
            continue
        if _is_scalar(raw_value):
            extracted[key_name] = raw_value
            scalar_count += 1
        elif isinstance(raw_value, dict):
            nested_map, nested_count = _extract_scalars_recursive(raw_value, depth + 1)
            if nested_map:
                extracted[key_name] = nested_map
                scalar_count += nested_count
        elif isinstance(raw_value, list):
            extracted[f"{key_name}_count"] = len(raw_value)
            scalar_count += 1
    return extracted, scalar_count


def parse_json_scalars(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Extract scalar leaves and array lengths from an arbitrary committed JSON snapshot."""
    raw_bytes = safe_read_bytes(repo_root, spec.raw_path)
    data = safe_load_json(repo_root, spec.raw_path)
    if not isinstance(data, dict):
        raise ValueError(f"JSON scalars source must be an object: {spec.raw_path}")
    scalars_map, scalar_count = _extract_scalars_recursive(data, depth=0)
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="json_scalars.v1",
        title=spec.title,
        status="PASS",
        metrics={
            "field_count": scalar_count,
            "data": scalars_map,
        },
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(raw_bytes),
    )
