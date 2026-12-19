---
title: docsync
description: 외부 의존성 없는 오프라인 결정론적 다중 저장소 문서일치·단일 사실 원장·마커 슬롯·주장 린트·SVG 배지 엔진
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# docsync

외부 패키지 의존성 없이 Python 3.9+ 표준 라이브러리만으로 동작하는 **오프라인 결정론적 문서일치(`Documentation Consistency`) 엔진**입니다.

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 다중 저장소에 복제된 리포트·기술 스택·허브 스크립트가 드리프트하고, 리포트 문서와 별개로 `README.md`·프로필 대문·정적 배지의 수동 수치가 실제 코드와 어긋납니다. 6개 독립 적대적 검증에서 확인된 스키마 혼입·위조 통과·`source-header B8/F002` 교착·한글 `\b` 미탐·`SVG` 잘림·허브 경로 탈출 취약점을 단일 엔진에서 원천 차단합니다. |
| **2. 어떻게 동작하는가 (`How`)** | **입력**: 순수 선언적 `.docsync.json`(셸 명령·임의 정규식 0건) + 코드/매니페스트(`live_code`) + 각 저장소 생산자가 남긴 오프라인 원시 산출물(`JUnit`/`JaCoCo`/`PIT`/`pytest`/`Vitest`/`Trivy`/`catalog.json` 등).<br>**처리**: ① `L0` 보안 커널(`O_NOFOLLOW`·`*.bak`/`.legacy`/비밀 파일 차단·안전 XML/JSON 파서·유출 정화) → ② `L1` 2-평면 사실 원장(`facts.v1.json` 순수 수치 + `evidence.v1.json` 출처·해시·재파싱 검증) → ③ `L2` CommonMark 펜스 인지 블록/인라인 마커 슬롯 주입 및 표준 `VERIFICATION.md`·`tech-stack`·`HUB.md` 렌더링 → ④ `L3` 한글 단위·이력 면제 주장 대조 린트 → ⑤ `L4` 오프라인 결정론적 `SVG` 배지(`NFC`·내장 글리프 폭·`WCAG >= 4.5:1`·`ElementTree`).<br>**출력**: 표준출력 6키 `cli-envelope.v1` JSON/NDJSON/평문 + 통일 포맷 마크다운·`SVG`·`.legacy/` 아카이브. |
| **3. 무엇으로 확인하는가 (`Verify`)** | `make check` 실행 시 `/usr/bin/python3`(3.9) + `python3`(3.14) 단위·적대적 보안 테스트, `arch-fitness.py --strict`(`FF-01~FF-08` 예외 0건), `cli-audit --strict --help-contract --broken-pipe`(`CLI-01~CLI-09`), `source-header lint --strict .`, `ruff check`, `gitleaks` 전수 통과(`exit 0`)로 검증합니다. |
| **4. 적용 경계 및 한계 (`Limit`)** | **의도적 제외**: 라이브 클라우드 소켓 프로버, 서비스별 Google Cloud 단위 원가 수식, 상반된 Terraform 비용/배포 토폴로지 가드, 상용 `SPDX` 법무 게이트, 대형 언어 모델 코드 리뷰, 로컬 에이전트 편집 훅은 `docsync`에 넣지 않고 각 도메인 생산자에 둡니다. 엔진 본체는 `AGPL-3.0-only`이나, 생성 산출물(JSON·마크다운·`SVG`·호출 워크플로 조각)은 [`LICENSE-OUTPUT-GRANT.md`](./LICENSE-OUTPUT-GRANT.md)에 따라 `CC0-1.0`으로 개방합니다. |

---

## 2. 표준 문서 포맷 및 `.legacy/` 규약

전체 저장소에 통일 적용하는 디렉터리 구조, 6대 마크다운 규격, 2중 마커 슬롯 문법, 구 문서 `.legacy/` 아카이브 규칙은 [`docs/DOCUMENT_FORMAT_SPEC.md`](./docs/DOCUMENT_FORMAT_SPEC.md)를 정본으로 삼습니다.

---

## 3. 명령줄 사용법

```bash
# 저장소 준비 상태 읽기 전용 점검 (6키 cli-envelope.v1 JSON 출력)
docsync status . --json

# 사실 원장 생성 + 표준 VERIFICATION.md·tech-stack 렌더링 + 슬롯 주입 + SVG 배지 생성
docsync sync .

# 풀 리퀘스트 <5초 오프라인 전체 무결성·재파싱·슬롯·배지·주장·유출 검증
docsync check . --strict

# 산문 주장·상대 링크·Makefile 타깃·문서 포맷 린트
docsync lint . --strict

# 제로 트러스트 다중 저장소 통합 허브 동기화 / 검증
docsync hub . --workspace-root .. --check

# 기존 구 포맷 리포트 문서를 .legacy/로 안전 아카이브
docsync archive-legacy . --dry-run
```

---

## 4. 지속적 통합 복합 액션 (GitHub Actions Composite Actions)

필수 브랜치 보호 체크 이름을 보존하고 `Dependabot` 자동 갱신을 받기 위해, 소비자 저장소는 `workflow_call` 대신 **불변 40자리 커밋 해시 + 유의적 버전 태그가 고정된 복합 액션**을 기존 잡 내부 단계로 호출합니다.

- `actions/check/action.yml` — 풀 리퀘스트 필수 게이트 (`docsync check --strict`, 읽기 전용)
- `actions/sync/action.yml` — 사실 원장·문서·슬롯·배지 동기화
- `actions/hub/action.yml` — 다중 저장소 제로 트러스트 허브 동기화 (`git show` 기반)

---

## 라이선스

엔진 본체: `AGPL-3.0-only` ([`LICENSE`](./LICENSE)) · 생성 산출물 및 호출 조각: `CC0-1.0` ([`LICENSE-OUTPUT-GRANT.md`](./LICENSE-OUTPUT-GRANT.md))
