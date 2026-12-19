# ---
# title: docsync-tests-init
# description: docsync 테스트 패키지 초기화 파일
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] unittest discover가 tests 패키지를 안정적으로 탐색할 수 있게 한다.
# [동작] 빈 패키지 초기화 모듈이다.
# [확인] python3 -m unittest discover -s tests -v로 확인한다.
# [한계] 테스트 로직은 개별 test_*.py 모듈에 둔다.

"""Test package for docsync."""
