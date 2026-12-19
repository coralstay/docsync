# ---
# title: docsync_core
# description: docsync 오프라인 결정론적 문서 포맷·필수 문서 매트릭스·사실 원장 엔진 패키지 버전 상수 정의
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 패키지 진입점의 순환 임포트(arch-fitness FF-04)를 원천 차단하기 위해 메가 배럴 재노출 없이
#   버전·스키마 상수만 선언한다.
# [동작] DOCSYNC_VERSION과 FACTS/MANIFEST 스키마 버전 상수를 제공한다.
# [확인] arch-fitness.py --strict 및 python3 -m unittest로 검증한다.
# [한계] 하위 모듈 심볼은 각 모듈에서 직접 임포트해야 한다.

"""Core version metadata for docsync."""

from __future__ import annotations

DOCSYNC_VERSION = "2.0.0"
SCHEMA_VERSION = 1
MANIFEST_SCHEMA_VERSION = 2
