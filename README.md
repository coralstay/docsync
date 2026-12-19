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

외부 패키지 의존성 없이 Python 3.9+ 표준 라이브러리만으로 다중 저장소의 코드·원시 검증 산출물·마크다운 문서·정적 `SVG` 배지를 단일 지점에서 일치시키는 **오프라인 결정론적 문서일치(`Documentation Consistency`) 엔진**입니다.

여러 저장소에 흩어진 리포트 생성기·기술 스택 문서·허브 집계기를 하나의 선언적 매니페스트(`.docsync.json`)로 통합해, 실시간 코드·매니페스트(`live_code`)와 오프라인 원시 산출물(`JUnit`·`JaCoCo`·`PIT`·`pytest`·`Vitest`·`Trivy`·`gitleaks` 등)을 재파싱해 타임스탬프 없는 순수 사실 원장(`facts.v1.json`)을 생성합니다. 이 단일 정본에서 표준 검증 리포트(`VERIFICATION.md`), `README.md` 마커 슬롯, 오프라인 `SVG` 배지, 제로 트러스트 통합 허브(`HUB.md`)를 결정론적으로 렌더링하고, 산문 내 수치·버전·링크·`Makefile` 타깃 드리프트를 차단합니다.

[![문서일치](docs/badges/status.svg)](docs/docsync/VERIFICATION.md)
[![라이선스](docs/badges/license.svg)](LICENSE-OUTPUT-GRANT.md)

<!-- docsync:start id="docsync.summary" -->
> **단일 정본 자체 검증 요약 (`docsync v1`)**: 종합 판정 **`PASS`** · 라이선스 **`AGPL-3.0-only`** (출력물 `CC0-1.0`) · 오프라인 Python 3.9+ 표준 라이브러리 전용 — [자체 검증 메타 리포트](docs/docsync/VERIFICATION.md) · [표준 문서 포맷 명세](docs/DOCUMENT_FORMAT_SPEC.md)
<!-- docsync:end id="docsync.summary" -->

---

## 시스템 아키텍처

```mermaid
flowchart LR
    Manifest[".docsync.json<br/>순수 선언 매니페스트<br/>(셸 명령·정규식 0건)"] --> L0
    Code["실시간 코드·매니페스트<br/>Gradle · npm · pyproject · @ArchTest<br/>catalog.json · Makefile · workflows"] --> L0
    Raw["오프라인 원시 산출물<br/>JUnit · JaCoCo · PIT · pytest · Vitest<br/>Trivy · gitleaks · Helm · Terraform"] --> L0

    subgraph Engine["docsync 5계층 오프라인 결정론 엔진 (Python 3.9+ 표준 라이브러리)"]
        L0["L0 보안 입출력 커널<br/>O_NOFOLLOW · *.bak/.legacy/비밀 차단<br/>안전 XML/JSON 파서 · 유출 정화"] --> L1["L1 2-평면 사실 원장<br/>facts.v1.json (순수 수치)<br/>evidence.v1.json (출처·SHA-256)"]
        L1 --> L2["L2 문서 · 슬롯 · 허브 · 아카이브<br/>VERIFICATION.md · tech-stack · HUB.md<br/>CommonMark 슬롯 · .legacy/ 보존"]
        L1 --> L3["L3 산문 주장 린터<br/>한글 단위 · 이력 면제 · 상대 링크<br/>Makefile 타깃 · 7필드 포맷 검사"]
        L1 --> L4["L4 배지 · 표준 CLI<br/>오프라인 WCAG SVG 배지<br/>6키 cli-envelope.v1 JSON/NDJSON"]
    end

    L2 --> OutDocs["표준 마크다운 · README 슬롯 · .legacy/"]
    L3 --> OutGate["풀 리퀘스트 5초 미만 오프라인 게이트"]
    L4 --> OutAssets["docs/badges/*.svg · 파이프 출력"]
```

---

## 확정 기술 스택 및 5계층 엔진 구성

| 영역 | 구성 및 설계 원칙 |
| :--- | :--- |
| **런타임 및 의존성** | `Python 3.9+` 표준 라이브러리 전용 (`macOS` 기본 `/usr/bin/python3` 3.9.6 및 `Python 3.14` 동일 통과, 외부 패키지 `0개`, 네트워크 호출 `0건`) |
| **`L0` 보안 입출력 커널** | `O_NOFOLLOW` + 정규 파일(`S_ISREG`) 검사, `..` 경로 탈출·심볼릭 링크·`*.bak`·`.legacy`·`.env`·`credentials.json`·`token.json`·`0600` 파일 차단, `XML` 외부 엔티티(`DOCTYPE`/`ENTITY`) 거부(표준 정적 `JaCoCo` 선언만 내부 서브셋 없이 안전 제거), 중복 `JSON` 키 및 중첩 깊이 제한, 원자적 파일 교체(`os.replace`) |
| **`L1` 2-평면 사실 원장** | 순수 수치·상태만 담는 `facts.v1.json`(타임스탬프·호스트명 `0건`, `sort_keys`, `Decimal` 반올림)과 수집 출처·`SHA-256` 해시를 담는 `evidence.v1.json` 분리. `docsync check`는 원시 파일을 직접 재파싱해 수치 위조를 차단 |
| **`L2` 문서·슬롯·허브·아카이브** | CommonMark 코드 펜스·인라인 코드 스팬을 보호하는 2중 마커 슬롯(`<!-- docsync:start id="..." -->` 블록 + `<!-- ds:id -->` 인라인), `source-header` 7필드 호환 본문 비교, 제로 트러스트 허브(`git show HEAD` 읽기 + 마크다운 셀 이스케이프), 구 리포트 `.legacy/` 무손실 보존 아카이브 |
| **`L3` 한국어 대응 주장 린터** | `NFC` 정규화 + 비숫자 경계 + 구분자(`+,;·|/`) 경계로 `ArchUnit 20개`·`TypeScript 5.8` 같은 산문 드리프트 탐지, 이력 문서(`docs/adr/**`, `CHANGELOG*`, `.legacy/**`) 및 비교 절 자동 면제, 깨진 상대 링크·미선언 `Makefile` 타깃·금지 머리말 키(`F002`) 차단 |
| **`L4` 오프라인 `SVG` · 표준 CLI** | `NFC` 정규화·내장 글리프 폭 표·Web Content Accessibility Guidelines(`>= 4.5:1`) 잉크 자동 선택·다크 모드 외곽선 적용 결정론적 `SVG` 생성, `CLI-01~CLI-09` 블랙박스 계약(6키 `cli-envelope.v1`, `NO_COLOR`, 닫힌 파이프 종료 코드 `141`) 준수 |
| **지속적 통합 연동** | 40자리 불변 커밋 해시 + 유의적 버전 태그로 고정 호출하는 GitHub Actions 복합 액션 3종([`actions/check`](actions/check/action.yml), [`actions/sync`](actions/sync/action.yml), [`actions/hub`](actions/hub/action.yml)) — 기존 브랜치 보호 필수 체크 이름 보존 |
| **라이선스 격리 모델** | 엔진 본체 `AGPL-3.0-only`([`LICENSE`](LICENSE)) + 생성 산출물(JSON·마크다운·`SVG`·호출 워크플로 조각) `CC0-1.0` 예외 부여([`LICENSE-OUTPUT-GRANT.md`](LICENSE-OUTPUT-GRANT.md)) — `Apache-2.0`·`MIT`·`GPL-2.0-only` 저장소와 프로세스 외 격리 실행 |

---

## 실측 검증 결과 및 품질 게이트

| 검증 게이트 | 도구 · 실행 기준 | 실측 결과 |
| :--- | :--- | :---: |
| **다중 파이썬 단위·적대적 보안 테스트** | `python3` (3.14.7) + `/usr/bin/python3` (3.9.6) `unittest` 6개 스위트 | **`26/26 OK` (양 버전 동일)** |
| **아키텍처 피트니스 함수 (`FF-01~FF-08`)** | `arch-fitness.py --strict docsync.py docsync_core` | **`PASS` (`files=20, violations=0`)** |
| **명령줄 블랙박스 계약 (`CLI-01~CLI-09`)** | `cli-audit ./docsync.py --strict --help-contract --broken-pipe` | **`PASS` (`9/9`)** |
| **정적 분석 · 머리말 · 비밀 유출 · 워크플로** | `ruff check .` · `source-header lint --strict .` · `gitleaks` · `actionlint` | **`0건 위반`** |
| **원격 GitHub Actions 지속적 통합** | [.github/workflows/ci.yml](.github/workflows/ci.yml) (`ubuntu-24.04`) | **`PASS` (`v1.0.1`)** |
| **전역 워크스페이스 실전 검증** | `coralstay` `antigravity` 담당 37개 저장소(`service`/`tool`/`archive`/`hub`) | **`37/37 PASS` (`findings=0`)** |

---

## 저장소 구조

```text
docsync/
├── docsync.py                       # 실행 진입점 (chmod 0755, ~/githubs/bin/docsync 심볼릭 링크 대상)
├── docsync_core/
│   ├── __init__.py                  # 버전(DOCSYNC_VERSION) 및 스키마 버전 상수
│   ├── models.py                    # 매니페스트·수집기·슬롯·배지·진단(Finding) 불변 데이터 모델
│   ├── io_guard.py                  # L0 보안 입출력 커널 (O_NOFOLLOW·경로 격리·안전 XML/JSON·원자 쓰기)
│   ├── redaction.py                 # 비밀·개인정보 유출 차단 및 마크다운·YAML 스칼라 이스케이프
│   ├── manifest.py                  # .docsync.json 허용 목록 로더 및 루트 LICENSE 자동 감지기
│   ├── live_code.py                 # Gradle·npm·pyproject·@ArchTest·catalog.json·Makefile·workflows 추출기
│   ├── parsers_xml.py               # 오프라인 JUnit·JaCoCo·PIT XML 파서 (Decimal 고정 반올림)
│   ├── parsers_json.py              # 오프라인 coverage.py·mut-audit·Vitest·Ruff·Trivy·gitleaks·Helm·Terraform 파서
│   ├── facts.py                     # L1 2-평면 facts.v1.json / evidence.v1.json 생성·재파싱 무결성 검증·템플릿 해석
│   ├── markdown_slots.py            # CommonMark 펜스 인지 블록/인라인 슬롯 치환 및 드리프트 검사
│   ├── reports_render.py            # 표준 VERIFICATION.md 결정론적 렌더러
│   ├── tech_stack.py                # docs/tech-stack/catalog.json 검증 및 마크다운 렌더러
│   ├── legacy.py                    # 구 포맷 리포트 .legacy/ 무손실 아카이버 및 인덱스 생성기
│   ├── hub.py                       # 제로 트러스트 다중 저장소 HUB.md 집계기 및 오프라인 허브 검증기
│   ├── claim_lint.py                # L3 한국어 대응 산문 주장·상대 링크·Makefile 타깃·포맷 린터
│   ├── svg_badge.py                 # L4 오프라인 WCAG 대비·NFC 글리프 폭 결정론적 SVG 배지 생성기
│   ├── commands.py                  # 하위 명령(status·sync·check·lint·badges·hub·archive-legacy·schema) 조율기
│   ├── render_cli.py                # 6키 cli-envelope.v1 JSON/NDJSON/평문 렌더러 및 6절 도움말
│   └── cli.py                       # 표준 인자 파서 및 SIGPIPE(141)/SIGINT(130) 종료 코드 처리
├── schemas/                         # JSON Schema 2020-12 계약 4종 (manifest, facts, evidence, hub-summary)
├── actions/                         # GitHub Actions 복합 액션 3종 (check, sync, hub)
├── docs/
│   ├── DOCUMENT_FORMAT_SPEC.md      # 표준 디렉터리·6대 마크다운 규격·저장소 목적별 README 5대 아키타입 정본
│   ├── badges/                      # 자체 오프라인 SVG 배지 (status.svg, license.svg)
│   └── docsync/                     # 자체 도그푸딩 산출물 (facts.v1.json, evidence.v1.json, VERIFICATION.md)
├── tests/                           # 6개 단위·보안·슬롯·배지·허브·CLI 계약 테스트 스위트
├── .github/workflows/ci.yml         # 지속적 통합 워크플로 (Python 3.9/3.12 · ruff · actionlint · gitleaks · 도그푸딩)
├── Makefile                         # make test · lint · check · sync · verify 실행 진입점
├── LICENSE                          # GNU AGPL-3.0-only (엔진 본체)
└── LICENSE-OUTPUT-GRANT.md          # CC0-1.0 출력물·템플릿·호출 조각 예외 부여
```

---

## 빠른 시작 및 지속적 통합 연동

### 1. 로컬 명령줄 실행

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
docsync hub . --workspace-root .. --git-show --check

# 기존 구 포맷 리포트 문서를 .legacy/로 안전 아카이브
docsync archive-legacy . --dry-run

# docsync 자체 전체 품질 게이트 실행
make check
```

### 2. GitHub Actions 복합 액션 연동 (불변 40자리 커밋 해시 고정)

소비자 저장소는 필수 브랜치 보호 체크 이름을 유지하기 위해 기존 잡 내부에 아래 단계를 추가합니다.

```yaml
- name: Enforce offline docsync v1 documentation consistency
  uses: coralstay/docsync/actions/check@98c233d00df4c616838481c74a312551802ee1dc # v1.0.1
```

- `actions/check` — 풀 리퀘스트 필수 오프라인 게이트 (`service` · `tool` · `archive` · `hub` 전 모드 지원)
- `actions/sync` — 사실 원장·표준 리포트·마커 슬롯·`SVG` 배지 동기화
- `actions/hub` — 주간 통합 허브 동기화 (`git show HEAD` 기반 제로 트러스트 집계)

---

## 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 저장소마다 복제된 리포트·기술 스택·허브 스크립트가 드리프트하고, 리포트와 별개로 `README.md`·프로필 대문·정적 배지의 수동 수치가 실제 코드(`ArchUnit` 규칙 수, `TypeScript` 버전, 기술 스택 종수)와 어긋나는 문제가 반복되었습니다. |
| **2. 어떻게 동작하는가 (`How`)** | 선언적 `.docsync.json`을 입력받아 `L0` 보안 커널에서 안전하게 읽고, `L1`에서 순수 사실 원장(`facts.v1.json`)과 증거 메타(`evidence.v1.json`)를 분리 생성한 뒤, `L2~L4`에서 표준 마크다운·슬롯·`SVG` 배지·주장 린트를 오프라인 결정론적으로 실행합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | `make check`로 Python 3.9/3.14 단위·적대적 보안 테스트(`26/26`), `arch-fitness --strict`(`0` 위반), `cli-audit --strict`(`9/9`), `source-header --strict`, `ruff`, `gitleaks`, `actionlint` 및 37개 저장소 전수 `docsync check --strict` 통과로 확인합니다. |
| **4. 적용 경계 및 한계 (`Limit`)** | 라이브 클라우드 소켓 프로버, 서비스별 원가 수식, 상반된 Terraform 가드, 법무 `SPDX` 게이트, 대형 언어 모델 코드 리뷰, 로컬 편집 훅은 의도적으로 제외해 각 도메인 생산자에 둡니다. 엔진 본체는 `AGPL-3.0-only`, 생성 산출물·호출 조각은 `CC0-1.0`으로 격리합니다. |

---

## 표준 문서 지도 및 라이선스

- **표준 문서 포맷 및 목적별 README 5대 아키타입 정본**: [`docs/DOCUMENT_FORMAT_SPEC.md`](docs/DOCUMENT_FORMAT_SPEC.md)
- **자체 도그푸딩 메타 리포트**: [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md)
- **JSON Schema 2020-12 계약**: [`schemas/docsync-manifest.v1.schema.json`](schemas/docsync-manifest.v1.schema.json) · [`schemas/facts.v1.schema.json`](schemas/facts.v1.schema.json) · [`schemas/evidence.v1.schema.json`](schemas/evidence.v1.schema.json) · [`schemas/hub-summary.v1.schema.json`](schemas/hub-summary.v1.schema.json)
- **라이선스**: 엔진 본체 `AGPL-3.0-only`([`LICENSE`](LICENSE)) · 생성 산출물 및 호출 조각 `CC0-1.0`([`LICENSE-OUTPUT-GRANT.md`](LICENSE-OUTPUT-GRANT.md))
