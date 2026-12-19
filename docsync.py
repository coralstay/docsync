#!/usr/bin/env python3
# ---
# title: docsync
# description: 오프라인 결정론적 다중 저장소 문서일치·사실 원장·슬롯·주장 린트·SVG 배지 엔진 실행 진입점
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] ~/githubs/bin/docsync 상대 심볼릭 링크로 직접 실행될 때 저장소 루트를 sys.path에 결정론적으로
#   추가하고 docsync_core.cli.main으로 위임하는 얇은 진입점이 필요하다.
# [동작] 입력: 명령줄 인자(sys.argv[1:]) → 처리: docsync_core.cli.main 실행 → 출력: 종료 코드 0/1/2/130/141.
# [확인] cli-audit ./docsync.py --strict --help-contract --broken-pipe --pipe-probe "status --json ." 통과.
# [한계] 모든 도메인 로직은 docsync_core/ 패키지에 있으며 본 파일은 실행 진입점 역할만 수행한다.

"""Executable entrypoint for docsync."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from docsync_core.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
