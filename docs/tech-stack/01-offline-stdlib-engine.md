---
title: docsync 기술 스택 — 01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지
description: 'Python 3.9+ 표준 라이브러리 L0~L3 모듈, POSIX O_NOFOLLOW/O_EXCL 보안 I/O, JSON Schema 2020-12·CommonMark 슬롯, 오프라인 WCAG 2.1 SVG 배지'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] 01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지 영역의 기술 근거·코드·공식 문서 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 실행으로 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 01. L0~L3 무의존 Python 엔진 · POSIX 보안 I/O · 스키마 · SVG 배지

> 상위 허브: [docsync 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

Python 3.9+ 표준 라이브러리 L0~L3 모듈, POSIX O_NOFOLLOW/O_EXCL 보안 I/O, JSON Schema 2020-12·CommonMark 슬롯, 오프라인 WCAG 2.1 SVG 배지

---

## Python 3.9+ Standard Library (L0~L3 Offline Engine) (`Python 3.9 ~ 3.14 (외부 패키지 0개)`)

- **분류**: 문서일치 핵심 엔진
- **역할**: XML/JSON 원시 재파싱(L1), T1~T7 문서 매트릭스·README 가독성(L2), 슬롯·허브·배지 생성(L3)을 외부 의존성 없이 수행
- **공식 문서 루트**: [https://docs.python.org/3/library/index.html](https://docs.python.org/3/library/index.html)
- **오픈소스 · 표준 저장소**: [https://github.com/python/cpython](https://github.com/python/cpython) (`v3.12.8`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`docsync.py`](../../docsync.py) | CLI 실행 진입점 |
| [`docsync_core/cli.py`](../../docsync_core/cli.py) | 서브커맨드(status/sync/check/lint/scaffold/badges/hub/schema) 라우터 |
| [`docsync_core/facts.py`](../../docsync_core/facts.py) | 원시 XML/JSON 재파싱 및 SHA-256 증거 봉인 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Python xml.etree & json & hashlib | [링크](https://docs.python.org/3/library/xml.etree.elementtree.html) | 정규식 코드 추출 없이 구조화 원시 산출물만 재파싱하고 SHA-256 봉인 |

---

## POSIX.1 Secure I/O (O_NOFOLLOW · O_EXCL) (`POSIX.1-2024 · L0 I/O Guard`)

- **분류**: 보안 입출력 커널
- **역할**: 심볼릭 링크 탈출(O_NOFOLLOW), 기존 파일 비덮어쓰기 스캐폴딩(O_EXCL), *.bak/.legacy 및 DOCTYPE 차단 강제
- **공식 문서 루트**: [https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html](https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`docs/SECURITY_BOUNDARY.md`](../../docs/SECURITY_BOUNDARY.md) | L0 입출력 경계 및 출구 정화 위협 모델 |
| [`tests/test_io_guard_and_security.py`](../../tests/test_io_guard_and_security.py) | 심볼릭 링크·경로 탈출·DOCTYPE 차단 보안 테스트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| POSIX open(2) O_NOFOLLOW & O_EXCL | [링크](https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html) | OS 파일 디스크립터 수준에서 심볼릭 링크·경합 덮어쓰기 원천 차단 |

---

## JSON Schema 2020-12 & CommonMark Slot Contracts (`JSON Schema 2020-12 · 5 Schemas · CommonMark`)

- **분류**: 스키마 · 마크다운 슬롯 계약
- **역할**: manifest v1/v2, facts, evidence, hub-summary 5종 스키마와 CommonMark 주석 슬롯 치환 규약 정의
- **공식 문서 루트**: [https://json-schema.org/draft/2020-12/json-schema-core](https://json-schema.org/draft/2020-12/json-schema-core)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`schemas`](../../schemas) | 5종 JSON Schema 2020-12 계약 파일 디렉터리 |
| [`docs/DOCUMENT_FORMAT_SPEC.md`](../../docs/DOCUMENT_FORMAT_SPEC.md) | T1~T7 필수 문서 매트릭스 및 통일 README 5단 요약·5절 규격 |
| [`docsync_core/doc_matrix.py`](../../docsync_core/doc_matrix.py) | 프로젝트 유형별 필수 문서·스텁 검증 모듈 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| JSON Schema Draft 2020-12 | [링크](https://json-schema.org/draft/2020-12/json-schema-core) | 선언 키 허용 목록과 원장 출력 구조를 기계 검증 |

---

## Offline WCAG 2.1 SVG Badge Generator (`SVG 1.1 · WCAG 2.1 Contrast`)

- **분류**: 오프라인 배지 렌더링
- **역할**: 외부 배지 서버(shields.io) 네트워크 호출 없이 접근성 대비(WCAG 2.1)를 충족하는 SVG 배지를 오프라인 생성
- **공식 문서 루트**: [https://www.w3.org/TR/WCAG21/](https://www.w3.org/TR/WCAG21/)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`tests/test_svg_badge.py`](../../tests/test_svg_badge.py) | SVG 생성·XML 이스케이프·대비 규칙 테스트 |
| [`docs/badges`](../../docs/badges) | 생성된 자체 라이선스·문서일치 오프라인 SVG 배지 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| W3C WCAG 2.1 Contrast Minimum | [링크](https://www.w3.org/TR/WCAG21/#contrast-minimum) | 외부 추적 픽셀 없이 명암비를 만족하는 자립형 SVG 배지 생성 |
