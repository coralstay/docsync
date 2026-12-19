---
title: document-format-spec
description: coralstay 다중 저장소 문서일치(docsync v2) 프로젝트 유형별 필수 문서 매트릭스·README 5단 요약 규격·스텁 차단 정본
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# coralstay 표준 문서 포맷 명세 v2 (`DOCUMENT_FORMAT_SPEC`)

<!-- [왜] 정규식 코드 추출과 산문 숫자 추측은 구문 변형·어순 변화에 취약하다. 반대로 프로젝트 유형별 필수 문서 누락·미작성 여부와 README 5단 요약·표·상대 링크 구조는 100% 결정론적으로 검증할 수 있다. -->
<!-- [동작] 7개 프로젝트 유형(T1~T7, T7-HUB 분리)의 필수 문서 역할 매트릭스, Settlebook 기준 README 5단 요약 규격, 스텁 마커 차단, 구조화 원시 산출물(XML/JSON) 슬롯·배지 규격을 고정한다. -->
<!-- [확인] docsync check --strict . 및 ~/githubs/bin/source-header lint --strict . 실행으로 기계적 준수를 검증한다. -->
<!-- [한계] 문서의 물리적 존재·최소 구조·README 연결만 검증하며, YAML 7필드 머리말 검증은 source-header에, 본문 서술의 사실성 검증은 원시 산출물 슬롯과 적대적 감사에 위임한다. -->

---

## 1. 도구 경계 (단일 책임 원칙)

- **`docsync`**: 프로젝트 유형별 필수 문서 존재·미작성(스텁) 차단, `README.md` 5단 요약·표·상대 링크 검증, 표준 초안 스캐폴딩(`docsync scaffold`), 구조화 원시 산출물(`XML`/`JSON`) 기반 `facts.v1.json`·`VERIFICATION.md`·마커 슬롯·`SVG` 배지·통합 허브(`HUB.md`) 생성.
- **`source-header`**: 소스·문서의 `YAML` 7필드 머리말(`F002`) 및 `[왜][동작][확인][한계]` 4절 주석 전담 검증 (`docsync`는 중복 검사하지 않음).
- **`gitleaks`**: 저장소 전체 비밀 키 유출 전담 감사 (`docsync`는 생성 출력물 직전 출구 정화만 수행).

---

## 2. 프로젝트 유형별 필수 문서 매트릭스 (`T1` ~ `T7`)

| 유형 코드 | `project_type` | 대상 유형 | `README` 3번째 진입점 라벨 | 필수 문서 역할 (`required_docs`) |
| :---: | :--- | :--- | :--- | :--- |
| **`T1`** | `web_service` | 클라우드 실운영 웹·API 서비스 | `웹 · API` | `architecture`, `database`, `api`, `deployment`, `cicd`, `runbook`, `security`, `tech_stack`, `docs_index`, `verification`, `ops_report`, `weekly_review`, `references` |
| **`T2`** | `system_tool` | 커널·시스템·보안 네이티브 도구 | `설치 · 쇼케이스` | `architecture`, `deployment`, `cicd`, `security`, `compatibility`, `docs_index`, `verification`, `references` |
| **`T3`** | `cli_engine` | 명령줄 도구 · 에이전트 제어 엔진 | `설치 · CLI` | `architecture`, `cli_contract`, `cicd`, `security`, `docs_index`, `verification`, `references` |
| **`T4`** | `verification_lab` | 독립 검증 랩 · 쇼케이스 프로토타입 | `쇼케이스 · 실행` | `architecture`, `scenarios`, `cicd`, `docs_index`, `verification`, `references` |
| **`T5`** | `research_archive` | 연구 · 공학 표준 · 필독 문헌 아카이브 | `핵심 정본 · 읽기 순서` | `taxonomy`, `audit_ledger`, `docs_index`, `references` |
| **`T6`** | `learning_track` | 학습 · 수련 트랙 및 카타 저장소 | `트랙 · 실습 실행` | `mirror_spec`, `docs_index`, `references` |
| **`T7`** | `meta_ops` | 패키지 배포 · 운영 · 심볼릭 링크 저장소 | `색인 · 설치` | `security`, `docs_index` |
| **`T7-HUB`** | `profile_hub` | 다중 저장소 프로필 대문 · 통합 검증 허브 | *(다중 카드 대문 구조)* | `verification_hub`, `docs_index` |

- 해당 유형의 필수 역할 중 특정 프로젝트에 정말 해당 없는 항목은 `.docsync.json`의 `not_applicable`에 8자 이상 사유를 명시할 수 있습니다.
- `documents`에 등록된 모든 경로는 ① 저장소 내부 실존(`O_NOFOLLOW`, `*.bak`/`.legacy` 차단), ② 실질 작성 완료(헤딩 1개 + 본문 최소 문자 수 + `<!-- docsync:stub -->` 및 단독 `TODO`/`TBD`/`WIP`/`작성 예정` 0건), ③ `README.md` 내 링크 연결을 모두 통과해야 합니다.

---

## 3. 표준 `README.md` 가독성 규격 (`5단 요약 + 통일 5절 + 220줄 상한`)

단일 프로젝트 저장소(`T1`~`T7`, `profile_hub` 제외)의 `README.md`는 모든 저장소에서 동일한 눈높이와 순서로 10초 안에 읽히도록 아래 규격을 따릅니다.

1. **최상위 제목 및 이모지 금지**: `# <저장소명>` 정확히 1개를 두고, 모든 마크다운 헤딩(`#`·`##`·`###`)에서 장식용 이모지를 금지합니다(`README_HEADING_EMOJI`).
2. **상단 5단 요약 카드 (`Settlebook` 기준)**:
   ```markdown
   - **소개**: 이 프로젝트가 해결하는 문제와 역할을 1~2문장으로 적습니다.
   - **실측 · 특징**: 기계 실측 수치(원시 산출물 기반)와 적용 경계·한계를 적습니다.
   - **<유형별 진입점>**: 라이브 웹·설치 명령·쇼케이스·읽기 순서 링크를 적습니다.
   - **설계 · 운영 문서**: 필수 설계·운영 문서 링크와 전체 문서 색인을 연결합니다.
   - **실측 · 근거**: 실측 리포트·통합 허브·참고 자료 링크를 연결합니다.
   ```
3. **통일 5절 `## ` 본문 골격 (`README_SECTION_MISSING` / `ORDER`)**:
   - `## 1. 핵심 구조` (아키텍처 다이어그램 또는 구성 표 1개)
   - `## 2. 저장소 구조` (최상위 디렉터리 트리 1개)
   - `## 3. 빠른 시작` (복사 실행 가능한 대표 명령 3~8줄)
   - `## 4. 문서 지도` (모든 설계·운영·검증·참고·상세 가이드 링크 표 1개)
   - `## 5. 적용 경계 및 라이선스` (의도적 제외 범위·한계 + 라이선스)
4. **루트 `README.md` 분량 상한 (`220`줄 이하, `README_TOO_LONG`)**: 장편 튜토리얼·명령 사전·상세 벤치마크는 단 1줄도 삭제하지 않고 `docs/GUIDE.md` 등 하위 문서로 분리한 뒤 `## 4. 문서 지도`에서 연결합니다.

---

## 4. 표준 디렉터리 배치 및 마커 슬롯 규격

| 경로 | 역할 | 작성자 경계 |
| :--- | :--- | :--- |
| `.docsync.json` | 선언적 매니페스트 v2 (`project_type`, `documents`, `not_applicable`, `raw_collectors`, `slots`, `badges`) | 사람 선언 |
| `docs/docsync/facts.v1.json` | 구조화 원시 산출물(`XML`/`JSON`) 전용 순수 결정론 사실 원장 (타임스탬프·호스트명·정규식 추출 0건) | `docsync` 단독 |
| `docs/docsync/evidence.v1.json` | 원시 파일 출처 및 `SHA-256` 해시 증거 매니페스트 | `docsync` 단독 |
| `docs/docsync/VERIFICATION.md` | 통일 3절 기계 실측 검증 리포트 | `docsync` 단독 |
| `docs/docsync/HUB.md` | 다중 저장소 제로 트러스트 통합 검증 허브 (`profile_hub` 전용) | `docsync` 단독 |
| `docs/badges/*.svg` | 오프라인 결정론 `SVG` 배지 (`NFC`, `WCAG >= 4.5:1`) | `docsync` 단독 |
| `docs/.legacy/` | 구 포맷 리포트 읽기 전용 보존 아카이브 (`docsync` 자동 면제) | 아카이브 동결 |

- **블록 슬롯**: `<!-- docsync:start id="slot.id" --> ... <!-- docsync:end id="slot.id" -->`
- **인라인 슬롯**: `<!-- ds:slot.id -->값<!-- /ds:slot.id -->` (백틱 바깥 배치, 코드 펜스 내부 예시 보호)
- **스텁 생성**: `docsync scaffold . --write-missing`은 기존 파일을 덮어쓰지 않고(`O_CREAT | O_EXCL`) 누락된 필수 문서 초안에 `<!-- docsync:stub -->` 마커를 넣어 생성합니다.
