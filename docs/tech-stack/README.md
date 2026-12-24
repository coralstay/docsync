---
title: docsync 기술 스택 · 공식 문서 · 표준·오픈소스 추적 허브
description: 'docsync 오프라인 결정론적 문서일치 엔진의 Python 3.9+ 표준 라이브러리 L0~L3 아키텍처, POSIX 보안 I/O, JSON Schema 2020-12, WCAG SVG 배지 및 자체 CI 검증 전 기술 스택 추적 지도'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] docsync 기술 스택을 코드·공식 문서·표준/오픈소스로 1:1 추적한다.
[동작] catalog.json에서 영역별 문서와 전체 기술 표를 결정론적으로 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 및 python3 -m unittest scripts/test_tech_stack_docs.py -v 실행으로 검증한다.
[한계] 오프라인 정합성만 검증하며 외부 URL 응답 코드는 별도 점검 대상이다.
-->

# docsync 기술 스택 · 공식 문서 · 표준·오픈소스 추적 허브

이 디렉터리는 `docsync` 저장소에 적용된 전체 기술 스택을 **우리 코드 → 공식 문서 루트 → 공식 문서 세부 절 → 표준·오픈소스 고정 참조** 4단계로 추적하는 단일 정본 허브입니다.

- **단일 정본 데이터**: [`catalog.json`](catalog.json) (총 **8종 기술** · 공식 문서 세부 절 **8건** · 표준/오픈소스 고정 참조 **1건**)
- **자동 무결성 검증**: `python3 scripts/generate_tech_stack_docs.py --check` (로컬 경로 실존 · 움직이는 브랜치 금지 · 워크플로 커버리지 · 마크다운 일치)
- **연계 문서**: [표준 문서 포맷 정본 (DOCUMENT_FORMAT_SPEC.md)](../DOCUMENT_FORMAT_SPEC.md)
- **연계 문서**: [보안 · 입출력 경계 (SECURITY_BOUNDARY.md)](../SECURITY_BOUNDARY.md)
- **연계 문서**: [자체 검증 리포트 (VERIFICATION.md)](../docsync/VERIFICATION.md)
- **연계 문서**: [참고 규격 (references/README.md)](../../references/README.md)

---

## 1. 영역별 상세 추적 문서

| 영역 문서 | 포함 기술 수 | 다루는 범위 |
| :--- | ---: | :--- |
| [01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지](01-offline-stdlib-engine.md) | 4 | Python 3.9+ 표준 라이브러리 L0~L3 모듈, POSIX O_NOFOLLOW/O_EXCL 보안 I/O, JSON Schema 2020-12·CommonMark 슬롯, 오프라인 WCAG 2.1 SVG 배지 |
| [02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트](02-ci-actions-and-quality.md) | 4 | GitHub Actions 복합 액션(check/sync/hub)·Python 3.9/3.12 매트릭스 CI, unittest, Ruff·source-header·Gitleaks·actionlint, arch-fitness·cli-audit 도그푸딩 |

---

## 2. 전체 기술 스택 한눈에 보기

| 영역 | 기술 | 버전 / 고정 기준 | 역할 요약 | 공식 문서 | 상세 추적 카드 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지 | **Python 3.9+ Standard Library (L0~L3 Offline Engine)** | `Python 3.9 ~ 3.14 (외부 패키지 0개)` | XML/JSON 원시 재파싱(L1), T1~T7 문서 매트릭스·README 가독성(L2), 슬롯·허브·배지 생성(L3)을 외부 의존성 없이 수행 | [공식 문서](https://docs.python.org/3/library/index.html) | [상세 추적](01-offline-stdlib-engine.md#python-39-standard-library-l0l3-offline-engine-python-39--314-외부-패키지-0개) |
| 01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지 | **POSIX.1 Secure I/O (O_NOFOLLOW · O_EXCL)** | `POSIX.1-2024 · L0 I/O Guard` | 심볼릭 링크 탈출(O_NOFOLLOW), 기존 파일 비덮어쓰기 스캐폴딩(O_EXCL), *.bak/.legacy 및 DOCTYPE 차단 강제 | [공식 문서](https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html) | [상세 추적](01-offline-stdlib-engine.md#posix1-secure-io-o_nofollow--o_excl-posix1-2024--l0-io-guard) |
| 01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지 | **JSON Schema 2020-12 & CommonMark Slot Contracts** | `JSON Schema 2020-12 · 5 Schemas · CommonMark` | manifest v1/v2, facts, evidence, hub-summary 5종 스키마와 CommonMark 주석 슬롯 치환 규약 정의 | [공식 문서](https://json-schema.org/draft/2020-12/json-schema-core) | [상세 추적](01-offline-stdlib-engine.md#json-schema-2020-12--commonmark-slot-contracts-json-schema-2020-12--5-schemas--commonmark) |
| 01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지 | **Offline WCAG 2.1 SVG Badge Generator** | `SVG 1.1 · WCAG 2.1 Contrast` | 외부 배지 서버(shields.io) 네트워크 호출 없이 접근성 대비(WCAG 2.1)를 충족하는 SVG 배지를 오프라인 생성 | [공식 문서](https://www.w3.org/TR/WCAG21/) | [상세 추적](01-offline-stdlib-engine.md#offline-wcag-21-svg-badge-generator-svg-11--wcag-21-contrast) |
| 02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트 | **GitHub Actions Composite Actions & Python Matrix CI** | `Python 3.9 & 3.12 Matrix · 3 Composite Actions` | 전 저장소에서 SHA 고정으로 호출하는 check/sync/hub 복합 액션 3종 제공 및 Python 3.9/3.12 매트릭스 검증 | [공식 문서](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action) | [상세 추적](02-ci-actions-and-quality.md#github-actions-composite-actions--python-matrix-ci-python-39--312-matrix--3-composite-actions) |
| 02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트 | **Python unittest (Py3.9 / Py3.12 / Py3.14 Matrix)** | `unittest discover (Zero External Deps)` | macOS 시스템 Python 3.9와 최신 Python 3.12/3.14 양쪽에서 파서·매트릭스·보안·CLI 계약 테스트 통과 강제 | [공식 문서](https://docs.python.org/3/library/unittest.html) | [상세 추적](02-ci-actions-and-quality.md#python-unittest-py39--py312--py314-matrix-unittest-discover-zero-external-deps) |
| 02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트 | **Ruff · source-header · Gitleaks · actionlint** | `Ruff (py39) · source-header · Gitleaks · actionlint` | 로컬 make lint에서 코드 린트, 4절 헤더, 워크플로 문법, 비밀 유출 0건 게이트 실행 | [공식 문서](https://docs.astral.sh/ruff/) | [상세 추적](02-ci-actions-and-quality.md#ruff--source-header--gitleaks--actionlint-ruff-py39--source-header--gitleaks--actionlint) |
| 02. GitHub Actions 복합 액션 · 교차 버전 매트릭스 · 자체 품질 게이트 | **arch-fitness (FF-01~08) & cli-audit (CLI-01~09)** | `arch-fitness --strict · cli-audit 9/9 PASS` | 모듈 크기·결합도 적합성(FF-01~08)과 도움말·SIGPIPE·JSON 파이프 계약(CLI-01~09) 자체 검증 | [공식 문서](https://github.com/coralstay/engineering-baselines) | [상세 추적](02-ci-actions-and-quality.md#arch-fitness-ff-0108--cli-audit-cli-0109-arch-fitness---strict--cli-audit-99-pass) |
