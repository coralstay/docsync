# ---
# title: docsync_core-parsers-systems
# description: 커널·시스템 관측 원시 리포트(eBPF SLA 벤치마크 JSON) 오프라인 결정론 파서
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] ebpf-wire-to-code-tracer의 bpf_sla_benchmark_report.json을 docsync 사실 원장과
#   통합 허브(HUB.md)로 편입해 구 build_verification_hub.py와의 중복을 해소해야 한다.
# [동작] bpf_sla_benchmark_report.json을 안전 읽기 후 3개 기둥 핵심 지표(ringbuf_drops,
#   all_zero_nmissed, rated_sla_rps, max_zero_drop_rps, total_bpf_memlock_mib)를 정규화한다.
# [확인] tests/test_facts_and_parsers.py에서 정상·드롭 실패 케이스를 단위 테스트로 검증한다.
# [한계] 커널 벤치마크를 직접 실행하지 않으며 커밋된 원시 JSON 파일만 오프라인 재파싱한다.

"""Offline deterministic parsers for kernel and system benchmark raw artifacts."""

from __future__ import annotations

from pathlib import Path

from docsync_core.io_guard import safe_load_json, safe_read_bytes, sha256_bytes
from docsync_core.models import CollectorSpec, ParsedCollectorResult, quantize_decimal


def parse_ebpf_sla_json(repo_root: Path, spec: CollectorSpec) -> ParsedCollectorResult:
    """Parse ebpf-wire-to-code-tracer bpf_sla_benchmark_report.json deterministically."""
    raw_bytes = safe_read_bytes(repo_root, spec.raw_path)
    data = safe_load_json(repo_root, spec.raw_path)
    if not isinstance(data, dict):
        raise ValueError(f"eBPF SLA JSON must be an object: {spec.raw_path}")
    pillar1 = data.get("pillar1_bpf_profiling") or {}
    pillar2 = data.get("pillar2_kretprobe_nmissed") or {}
    pillar3 = data.get("pillar3_openloop_sla") or {}
    ringbuf_drops = int(pillar1.get("ringbuf_drops", 0))
    all_zero_nmissed = bool(pillar2.get("all_zero_nmissed", False))
    rated_sla_rps = int(pillar3.get("rated_sla_rps", 0))
    max_zero_drop_rps = int(pillar3.get("max_zero_drop_rps", 0))
    memlock_mib = quantize_decimal(pillar1.get("total_bpf_memlock_mib", 0.0), 2)
    status = "PASS" if ringbuf_drops == 0 and all_zero_nmissed and rated_sla_rps > 0 else "FAIL"
    return ParsedCollectorResult(
        collector_id=spec.collector_id,
        kind="ebpf_sla.v1",
        title=spec.title,
        status=status,
        metrics={
            "ringbuf_drops": ringbuf_drops,
            "all_zero_nmissed": all_zero_nmissed,
            "rated_sla_rps": rated_sla_rps,
            "max_zero_drop_rps": max_zero_drop_rps,
            "memlock_mib": memlock_mib,
        },
        raw_path=spec.raw_path,
        raw_sha256=sha256_bytes(raw_bytes),
    )
