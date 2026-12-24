---
title: docsync 기술 스택 — 02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트
description: 'GitHub Actions 복합 액션(check/sync/hub)·Python 3.9/3.12 매트릭스 CI, unittest, Ruff·source-header·Gitleaks·actionlint, arch-fitness·cli-audit 도그푸딩'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] 02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트 영역의 기술 근거·코드·공식 문서 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 실행으로 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트

> 상위 허브: [docsync 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

GitHub Actions 복합 액션(check/sync/hub)·Python 3.9/3.12 매트릭스 CI, unittest, Ruff·source-header·Gitleaks·actionlint, arch-fitness·cli-audit 도그푸딩

---

## GitHub Actions Composite Actions & Python Matrix CI (`Python 3.9 & 3.12 Matrix · 3 Composite Actions`)

- **분류**: 재사용 CI 액션 · 교차 버전 검증
- **역할**: 전 저장소에서 SHA 고정으로 호출하는 check/sync/hub 복합 액션 3종 제공 및 Python 3.9/3.12 매트릭스 검증
- **공식 문서 루트**: [https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action)
- **오픈소스 · 표준 저장소**: [https://github.com/actions/setup-python](https://github.com/actions/setup-python) (`a309ff8b426b58ec0e2a45f0f869d46889d02405`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`actions`](../../actions) | check·sync·hub GitHub Actions 복합 액션 3종 |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | Python 3.9/3.12 단위·보안·자체 도그푸딩 CI |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Creating a Composite Action | [링크](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action) | 단일 SHA 고정 복합 액션으로 다중 저장소 CI 문서일치 게이트 표준화 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| actions/setup-python 고정 커밋 a309ff8b426b | [참조](https://github.com/actions/setup-python/tree/a309ff8b426b58ec0e2a45f0f869d46889d02405) | CI 고정 setup-python 커밋 |

---

## Python unittest (Py3.9 / Py3.12 / Py3.14 Matrix) (`unittest discover (Zero External Deps)`)

- **분류**: 단위 · 보안 · 계약 검증
- **역할**: macOS 시스템 Python 3.9와 최신 Python 3.12/3.14 양쪽에서 파서·매트릭스·보안·CLI 계약 테스트 통과 강제
- **공식 문서 루트**: [https://docs.python.org/3/library/unittest.html](https://docs.python.org/3/library/unittest.html)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`tests/test_cli_contract.py`](../../tests/test_cli_contract.py) | CLI 도움말·JSON·종료 코드 계약 테스트 |
| [`tests/test_facts_and_parsers.py`](../../tests/test_facts_and_parsers.py) | 원시 XML/JSON 파서 및 사실 원장 단위 테스트 |
| [`Makefile`](../../Makefile) | make test 및 make test-py39 타깃 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Python unittest Discovery | [링크](https://docs.python.org/3/library/unittest.html) | 외부 러너 의존 없이 Python 3.9~3.14 동일 스위트 실행 |

---

## Ruff · source-header · Gitleaks · actionlint (`Ruff (py39) · source-header · Gitleaks · actionlint`)

- **분류**: 정적 품질 · 보안 린트
- **역할**: 로컬 make lint에서 코드 린트, 4절 헤더, 워크플로 문법, 비밀 유출 0건 게이트 실행
- **공식 문서 루트**: [https://docs.astral.sh/ruff/](https://docs.astral.sh/ruff/)
- **오픈소스 · 표준 저장소**: [https://github.com/astral-sh/ruff](https://github.com/astral-sh/ruff) (`0.14.10`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`pyproject.toml`](../../pyproject.toml) | Ruff target-version=py39 및 isort 규칙 설정 |
| [`Makefile`](../../Makefile) | ruff·source-header·actionlint·gitleaks 통합 lint 타깃 |
| [`.source-header.json`](../../.source-header.json) | YAML 머리말 및 4절 주석 검사 설정 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Ruff Python 3.9 Linting | [링크](https://docs.astral.sh/ruff/rules/) | Python 3.9 문법 제약 및 정적 결함 사전 차단 |

---

## arch-fitness (FF-01~08) & cli-audit (CLI-01~09) (`arch-fitness --strict · cli-audit 9/9 PASS`)

- **분류**: 아키텍처 적합성 · CLI 블랙박스 감사
- **역할**: 모듈 크기·결합도 적합성(FF-01~08)과 도움말·SIGPIPE·JSON 파이프 계약(CLI-01~09) 자체 검증
- **공식 문서 루트**: [https://github.com/coralstay/engineering-baselines](https://github.com/coralstay/engineering-baselines)
- **오픈소스 · 표준 저장소**: [https://github.com/coralstay/engineering-baselines](https://github.com/coralstay/engineering-baselines) (`2026-12`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Makefile`](../../Makefile) | make fitness 및 make audit 자체 검증 게이트 |
| [`.docsync.json`](../../.docsync.json) | 자체 도그푸딩 매니페스트 및 배지 정의 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Workspace Engineering Baselines | [링크](https://github.com/coralstay/engineering-baselines) | CLI 계약과 모듈 계층 적합성을 기계적으로 강제 |
