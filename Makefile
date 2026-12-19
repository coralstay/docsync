# ---
# title: docsync-Makefile
# description: docsync 단위·보안 테스트(Python 3.9/3.14), arch-fitness, cli-audit, source-header, ruff 통합 검증 진입점
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---

SYSTEM_PYTHON ?= /usr/bin/python3
PYTHON ?= python3

.PHONY: help test test-py39 lint fitness audit check

help: ## 사용 가능한 타깃 목록 출력
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-16s %s\n", $$1, $$2}'

test: ## 현재 python3로 전체 단위·보안·계약 테스트 실행
	$(PYTHON) -B -m unittest discover -s tests -v

test-py39: ## macOS 시스템 /usr/bin/python3(3.9) 호환성 테스트 실행
	$(SYSTEM_PYTHON) -B -m unittest discover -s tests -v

lint: ## ruff·source-header·actionlint·gitleaks 정적 검사
	../bin/ruff check .
	../bin/source-header lint --strict .
	@if [ -d .github/workflows ]; then ../bin/actionlint; fi
	../bin/gitleaks detect --source . --no-git --redact

fitness: ## arch-fitness.py FF-01~FF-08 엄격 아키텍처 적합성 검사
	$(PYTHON) ../dev-tools/engineering-baselines/arch-fitness.py --strict docsync.py docsync_core

audit: ## cli-audit CLI-01~CLI-09 블랙박스 계약 감사
	../bin/cli-audit ./docsync.py --strict --help-contract --broken-pipe --pipe-probe "status . --json"

check: test test-py39 lint fitness audit ## 전체 품질 게이트 일괄 검증
