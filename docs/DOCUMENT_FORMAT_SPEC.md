---
title: document-format-spec
description: coralstay 다중 저장소 문서일치(docsync) 표준 문서 디렉터리·6대 마크다운 규격·마커 슬롯 문법 및 .legacy 격리 기준 v1
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# coralstay 표준 문서 포맷 명세 v1 (`DOCUMENT_FORMAT_SPEC`)

<!-- [왜] 저장소마다 제각각 작성된 리포트·기술 스택·개요 문서의 디렉터리 구조, 머리말, 표 열, 수치 표기가 어긋나 문서 드리프트와 수동 전사 오류가 반복된다. -->
<!-- [동작] docsync가 관리하는 모든 저장소의 표준 경로(docs/docsync/, docs/.legacy/), 6대 마크다운 골격, 2중 마커 슬롯, 2-평면 사실 원장(facts.v1.json + evidence.v1.json) 규격을 고정한다. -->
<!-- [확인] docsync check --strict 및 source-header lint --strict . 실행으로 모든 규격의 기계적 준수를 검증한다. -->
<!-- [한계] 과거 아키텍처 결정 기록(docs/adr/**), 변경 이력(CHANGELOG*), 장애 분석(troubleshooting/**), 구 리포트 아카이브(.legacy/**)는 역사적 기록으로 보존하며 현행 주장 대조 린트에서 면제한다. -->

---

## 1. 표준 디렉터리 배치 (`Canonical Layout`)

| 경로 | 역할 | 작성자 경계 |
| :--- | :--- | :--- |
| `.docsync.json` | 저장소별 선언적 문서일치 매니페스트 (셸 명령·임의 정규식 0건) | 사람 선언 |
| `docs/docsync/facts.v1.json` | 순수 결정론적 사실 원장 (타임스탬프·호스트명·소요시간 0건, `sort_keys`, `Decimal`) | `docsync` 단독 |
| `docs/docsync/evidence.v1.json` | 수집기별 증거 출처(`collected`/`preserved`) · `SHA-256` · 관측 커밋 · 시각 · 만료 정책 | `docsync` 단독 |
| `docs/docsync/VERIFICATION.md` | 표준 기계 실측 검증 리포트 (통일된 5절 골격) | `docsync` 단독 |
| `docs/docsync/HUB.md` | 다중 저장소 통합 검증 허브 (`.github-profile` 등 허브 저장소 전용) | `docsync` 단독 |
| `docs/tech-stack/*.md` | 기술 스택·공식 문서·오픈소스 퍼머링크 문서 (`catalog.json` 단일 정본 기반) | `docsync` 단독 |
| `docs/badges/*.svg` (또는 `badges/*.svg`) | 오프라인 결정론적 `SVG` 배지 (`NFC`, 내장 글리프 폭, `WCAG >= 4.5:1`, `ElementTree`) | `docsync` 단독 |
| `README.md` | 사람 서술 개요 + `<!-- docsync:start -->` / `<!-- ds:id -->` 슬롯 주입 구간 | 사람 + `docsync` 슬롯 |
| `docs/.legacy/` (또는 `reports/.legacy/`) | `docsync` 전환 이전 구 리포트·문서 보존 아카이브 (읽기 전용, `docsync`·`source-header` 자동 면제) | 아카이브 동결 |

---

## 2. 표준 마크다운 문서 6대 규격

1. **YAML 머리말 (`source-header` 7필드 표준, 커스텀 키 0개)**:
   - 필수 7필드(`title`, `description`, `authors`, `license`, `status`, `created_date`, `updated_date`)만 사용하며 `license`는 대상 저장소 루트 `LICENSE`를 자동 승계합니다.
   - `docsync` 메타데이터나 해시를 YAML 머리말에 절대 추가하지 않습니다(`source-header F002` 방지).
2. **4절 설계 요약 (`[왜] [동작] [확인] [한계]`)**:
   - 표준 생성 리포트는 상단에 생성 원천·기준 원장·재검증 명령·적용 경계를 일관된 형식으로 명시합니다.
3. **2중 마커 슬롯 문법 (`Block` + `Inline`)**:
   - **블록 슬롯** (독립 줄 전용, 표·목록·요약 카드):
     ```markdown
     <!-- docsync:start id="repo.summary" -->
     ...생성 내용...
     <!-- docsync:end id="repo.summary" -->
     ```
   - **인라인 슬롯** (문장 내부 단일 수치, **반드시 백틱 바깥**에 배치):
     ```markdown
     <!-- ds:archunit.count -->`23`<!-- /ds:archunit.count -->
     ```
   - 모든 슬롯은 코드 펜스(```` ``` ```` / `~~~`)·인라인 코드 스팬 내부의 예시 문구를 건드리지 않으며, 중첩·미닫힘·중복 식별자를 즉시 거부합니다.
4. **사실 등급 2분리 (`live_code` vs `snapshot_report`)**:
   - `live_code`: 코드·매니페스트(`build.gradle.kts`, `package.json`, `pyproject.toml`, `catalog.json`, `@ArchTest`, `Makefile`)에서 `<5초`로 추출되는 현행 사실 → 풀 리퀘스트마다 즉시 강제.
   - `snapshot_report`: 무거운 테스트·운영 수집기(`JUnit`, `JaCoCo`, `PIT`, `pytest`, `Vitest`, `Trivy`, `ops`)가 남긴 원시 스냅샷 → `docsync check`는 원시 파일 `SHA-256` + 순수 파서 재실행 + 마크다운 일치만 검증하며 `HEAD` 커밋 해시 일치를 강제하지 않습니다.
5. **표·수치·풀 네임 표기 규격**:
   - 표 정렬은 텍스트 좌측(`:---`), 판정 중앙(`:---:`), 숫자 우측(`---:`)으로 통일합니다.
   - 표 셀 내 `|`는 `\|`로 이스케이프하고 줄바꿈·제어문자를 금지합니다.
   - 한국어 산문에서 임의 약어 단독 표기를 피하고 풀 네임 또는 합의된 한국어 표현을 사용합니다.
6. **`.legacy/` 보존 격리 규약**:
   - 기존 구 포맷 리포트 문서를 새 포맷으로 전환할 때 원본을 삭제하지 않고 `<문서루트>/.legacy/`로 이동해 이력을 보존합니다.
   - `docsync` 입출력 커널은 `*.bak`, `*.legacy`, `.legacy/**` 경로를 자동으로 스캔·린트·주입 대상에서 제외합니다.
