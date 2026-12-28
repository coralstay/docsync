# ---
# title: docsync_core-models
# description: docsync 선언적 매니페스트·프로젝트 유형·사실 원장·증거·진단·배지 불변 도메인 모델 및 Decimal 반올림
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-28'
# ---
# [왜] 프로젝트 유형별 문서 매트릭스·포맷 검증·사실 원장·슬롯 바인딩 결과를 불변 데이터 모델로 고정하고
#   IEEE 754 이진 부동소수점 오차 없이 결정론적 백분율 반올림을 보장해야 한다.
# [동작] frozen dataclass 도메인 모델과 Decimal(ROUND_HALF_UP) 백분율·통화 반올림 함수를 제공한다.
# [확인] tests/test_facts_and_parsers.py 및 /usr/bin/python3(3.9) 단위 테스트로 검증한다.
# [한계] Python 3.9 호환을 위해 dataclass(slots=True)는 사용하지 않는다.

"""Immutable domain models and deterministic numeric helpers for docsync."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from typing import Any


@dataclass(frozen=True)
class Finding:
    """Single deterministic lint, integrity, or security diagnostic."""

    code: str
    severity: str
    path: str
    line: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize diagnostic to JSON-safe dictionary."""
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }


@dataclass(frozen=True)
class CollectorSpec:
    """Declarative raw-artifact collector specification."""

    collector_id: str
    parser: str
    raw_path: str
    title: str
    min_score: float | None = None
    max_age_days: int | None = None
    optional: bool = False


@dataclass(frozen=True)
class SlotBinding:
    """Declarative slot injection template for a single marker identifier."""

    slot_id: str
    kind: str
    template: str
    required: bool = True


@dataclass(frozen=True)
class NumberAuditSpec:
    """Declarative configuration for untracked numeric measurement claim auditing."""

    files: tuple[str, ...] = ()
    ignore_tokens: tuple[str, ...] = ()


@dataclass(frozen=True)
class SlotFileSpec:
    """Target Markdown document and its declared slot bindings."""

    file_path: str
    bindings: tuple[SlotBinding, ...]


@dataclass(frozen=True)
class BadgeSpec:
    """Offline deterministic SVG badge specification."""

    output: str
    label: str
    value_template: str
    color: str
    label_color: str = "#24292f"


@dataclass(frozen=True)
class HubSourceSpec:
    """Downstream repository source entry for zero-trust hub aggregation."""

    slug: str
    repository: str
    facts_relpath: str
    local_relpath: str = ""
    evidence_relpath: str = ""


@dataclass(frozen=True)
class ReadmeFormatSpec:
    """Declarative README and Markdown formatting validation configuration."""

    files: tuple[str, ...] = ("README.md",)
    check_summary_card: bool = True
    check_sections: bool = True
    forbid_heading_emoji: bool = True
    check_relative_links: bool = True
    check_tables: bool = True
    max_readme_lines: int = 220
    min_doc_chars: int = 40


@dataclass(frozen=True)
class DocsyncManifest:
    """Validated declarative .docsync.json manifest (v2 canonical, v1 deprecated)."""

    repository: str
    mode: str
    repo_license: str
    schema_version: int = 2
    project_type: str = ""
    documents: dict[str, str] = field(default_factory=dict)
    not_applicable: dict[str, str] = field(default_factory=dict)
    readme_format: ReadmeFormatSpec = field(default_factory=ReadmeFormatSpec)
    facts_output: str = "docs/docsync/facts.v1.json"
    evidence_output: str = "docs/docsync/evidence.v1.json"
    verification_doc: str = "docs/docsync/VERIFICATION.md"
    legacy_dir: str = "docs/.legacy"
    legacy_sources: tuple[str, ...] = ()
    raw_collectors: tuple[CollectorSpec, ...] = ()
    tech_stack: dict[str, str] = field(default_factory=dict)
    slots: tuple[SlotFileSpec, ...] = ()
    badges: tuple[BadgeSpec, ...] = ()
    number_audit: NumberAuditSpec = field(default_factory=NumberAuditSpec)
    hub_output_doc: str = ""
    hub_summary_output: str = ""
    hub_sources: tuple[HubSourceSpec, ...] = ()


@dataclass(frozen=True)
class ParsedCollectorResult:
    """Normalized output returned by a pure offline raw-artifact parser."""

    collector_id: str
    kind: str
    title: str
    status: str
    metrics: dict[str, Any]
    raw_path: str
    raw_sha256: str


def quantize_percent(covered: int, total: int, decimals: int = 2) -> float:
    """Compute deterministic percentage using Decimal ROUND_HALF_UP."""
    if total <= 0:
        return 0.0
    quantum = Decimal("1").scaleb(-decimals)
    ratio = (Decimal(covered) * Decimal(100)) / Decimal(total)
    return float(ratio.quantize(quantum, rounding=ROUND_HALF_UP))


def quantize_decimal(raw_number: float | int | str, decimals: int = 2) -> float:
    """Quantize numeric value deterministically via Decimal ROUND_HALF_UP."""
    quantum = Decimal("1").scaleb(-decimals)
    parsed = Decimal(str(raw_number))
    return float(parsed.quantize(quantum, rounding=ROUND_HALF_UP))
