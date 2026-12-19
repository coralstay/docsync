---
title: docsync
description: 외부 의존성 없는 오프라인 결정론적 프로젝트 유형별 문서 매트릭스·README 포맷 검증·스캐폴딩·사실 원장·SVG 배지 엔진
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# docsync

- **소개**: 외부 패키지 의존성 없이 Python 3.9 이상 표준 라이브러리만으로 프로젝트 유형(`T1`~`T7`)별 필수 문서 누락·미작성 여부를 검증하고, 표준 `README.md` 5단 요약 포맷과 기계 생성 원시 산출물(`XML`/`JSON`) 기반 사실 원장·배지·허브를 결정론적으로 유지하는 문서 작성·검증 엔진입니다.
- **실측 · 특징**: Python 3.9·3.14 양 버전 `unittest 28/28`, `arch-fitness --strict 0건 위반`, `cli-audit 9/9 PASS`, `ruff`·`source-header`·`gitleaks`·`actionlint 0건`, 정규식 코드 추출 및 산문 숫자 추측 0건. *(한계: 문서의 물리적 존재·최소 구조·`README.md` 연결만 검증하며 본문 서술의 사실성 판정은 제외)*
- **설치 · CLI**: `~/githubs/bin/docsync` (`status` · `sync` · `check` · `lint` · `scaffold` · `badges` · `hub` · `archive-legacy` · `schema`) · [JSON Schema 계약 (`schemas/`)](schemas/)
- **설계 · 운영 문서**: [아키텍처·포맷 정본 (`DOCUMENT_FORMAT_SPEC.md`)](docs/DOCUMENT_FORMAT_SPEC.md) · [CLI 계약·스키마 (`schemas/`)](schemas/) · [지속적 통합 워크플로 (`ci.yml`)](.github/workflows/ci.yml) · [보안·입출력 경계 (`SECURITY_BOUNDARY.md`)](docs/SECURITY_BOUNDARY.md) · [전체 문서 (`docs/`)](docs/)
- **실측 · 근거**: [자체 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [참고 규격 및 출처 (`references/README.md`)](references/README.md) · [출력물 라이선스 예외 (`LICENSE-OUTPUT-GRANT.md`)](LICENSE-OUTPUT-GRANT.md)

[![문서일치](docs/badges/status.svg)](docs/docsync/VERIFICATION.md)
[![라이선스](docs/badges/license.svg)](LICENSE-OUTPUT-GRANT.md)

<!-- docsync:start id="docsync.summary" -->
> **단일 정본 자체 검증 요약 (`docsync v2`)**: 종합 판정 **`PASS`** · 라이선스 **`AGPL-3.0-only`** (출력물 `CC0-1.0`) · 오프라인 Python 3.9+ 표준 라이브러리 전용 — [자체 검증 메타 리포트](docs/docsync/VERIFICATION.md) · [표준 문서 포맷 명세](docs/DOCUMENT_FORMAT_SPEC.md)
<!-- docsync:end id="docsync.summary" -->

---

## 시스템 아키텍처

```mermaid
flowchart LR
    Manifest[".docsync.json (v2)<br/>project_type · documents · not_applicable<br/>(셸 명령·정규식 추출 0건)"] --> L0
    Docs["저장소 문서 트리<br/>README.md · docs/ · references/"] --> L0
    Raw["구조화 원시 산출물<br/>JUnit · JaCoCo · PIT · pytest · Vitest<br/>Trivy · gitleaks · Helm · Terraform"] --> L0

    subgraph Engine["docsync v2 오프라인 결정론 엔진 (Python 3.9+ 표준 라이브러리)"]
        L0["L0 보안 입출력 커널<br/>O_NOFOLLOW · *.bak/.legacy/비밀 차단<br/>안전 XML/JSON 파서 · 유출 정화"] --> L1["L1 원시 산출물 사실 원장<br/>facts.v1.json (순수 수치)<br/>evidence.v1.json (출처·SHA-256)"]
        L0 --> L2["L2 문서 매트릭스 · README 포맷<br/>project_types(T1~T7) · 스텁 차단<br/>5단 요약·표·상대 링크 · scaffold(O_EXCL)"]
        L1 --> L3["L3 리포트 · 슬롯 · 허브 · 배지<br/>VERIFICATION.md · HUB.md · SVG 배지<br/>CommonMark 슬롯 · .legacy/ 보존"]
    end

    L2 --> OutLint["누락·스텁·미연결·포맷 게이트 + README 초안"]
    L3 --> OutAssets["표준 리포트 · README 슬롯 · docs/badges/*.svg"]
```

---

## 확정 기술 스택 및 핵심 구성

| 영역 | 구성 및 설계 원칙 |
| :--- | :--- |
| **런타임 및 의존성** | `Python 3.9+` 표준 라이브러리 전용 (`macOS` `/usr/bin/python3` 3.9.6 및 `Python 3.14` 동일 통과, 외부 패키지 `0개`, 네트워크 호출 `0건`) |
| **`L0` 보안 입출력 커널** | `O_NOFOLLOW` + 정규 파일(`S_ISREG`) 검사, `..` 경로 탈출·심볼릭 링크·`*.bak`·`.legacy`·`.env`·`0600` 파일 차단, `XML DOCTYPE` 거부, 중복 `JSON` 키 차단, 원자 교체(`os.replace`) |
| **`L1` 구조화 사실 원장** | 오직 기계 생성 원시 산출물(`XML`/`JSON`)만 파싱해 타임스탬프 없는 `facts.v1.json`과 `SHA-256` 증거 `evidence.v1.json`을 생성. 정규식 코드 추출 `0건` |
| **`L2` 문서 매트릭스 · 포맷 · 스캐폴딩** | 7개 유형(`T1`~`T7`, `profile_hub` 분리) 필수 문서 존재·미작성 스텁(`<!-- docsync:stub -->`)·`README.md` 링크 연결·5단 요약·표 열/정렬·상대 링크 검증. `scaffold --write-missing`은 `O_CREAT \| O_EXCL`로 기존 파일 비덮어쓰기 |
| **`L3` 슬롯 · 배지 · 제로 트러스트 허브** | CommonMark 펜스 보호 마커 슬롯(`<!-- docsync:start -->` / `<!-- ds:id -->`), 오프라인 `WCAG >= 4.5:1` `SVG` 배지, `git show HEAD` 기반 통합 허브(`HUB.md`), `.legacy/` 무손실 아카이브 |
| **역할 경계 (`~/githubs/bin`)** | `YAML` 7필드 머리말 및 `[왜·동작·확인·한계]` 4절 검증은 `source-header`에, 저장소 전체 비밀 키 감사는 `gitleaks`에 위임 |

---

## 저장소 구조

```text
docsync/
├── docsync.py                       # 실행 진입점 (~/githubs/bin/docsync 심볼릭 링크 대상)
├── docsync_core/
│   ├── project_types.py             # T1~T7·profile_hub 프로젝트 유형 및 필수 문서 역할 단일 정본
│   ├── doc_matrix.py                # 필수 문서 누락·미작성(스텁)·README 링크 교차 검증기
│   ├── readme_format.py             # README 5단 요약·표·상대 링크 검증기 및 비덮어쓰기 스캐폴더
│   ├── io_guard.py · redaction.py   # L0 보안 입출력 커널 및 출구 정화
│   ├── manifest.py · models.py      # v2(v1 과도기 경고) 선언적 매니페스트 로더 및 불변 모델
│   ├── parsers_xml.py · parsers_json.py · facts.py  # 구조화 원시 산출물 파서 및 사실 원장
│   ├── markdown_slots.py · reports_render.py · tech_stack.py · legacy.py · hub.py
│   └── svg_badge.py · commands.py · render_cli.py · cli.py
├── schemas/                         # JSON Schema 2020-12 계약 5종 (manifest v1/v2, facts, evidence, hub)
├── actions/                         # GitHub Actions 복합 액션 3종 (check, sync, hub)
├── docs/                            # DOCUMENT_FORMAT_SPEC.md, SECURITY_BOUNDARY.md, badges/, docsync/
├── references/                      # README.md (적용 표준 규격 및 내부 계약 출처)
└── tests/                           # 6개 단위·보안·문서 매트릭스·슬롯·배지·허브·CLI 계약 테스트 스위트
```

---

## 빠른 시작

```bash
# 저장소 준비 상태 및 프로젝트 유형 점검 (6키 cli-envelope.v1 JSON 출력)
docsync status . --json

# 프로젝트 유형에 맞는 표준 README 5단 요약 초안 제안 (읽기 전용 미리보기)
docsync scaffold . --json

# 누락된 필수 문서 스텁만 기존 파일 덮어쓰기 없이(O_EXCL) 생성
docsync scaffold . --write-missing

# 사실 원장·표준 리포트·마커 슬롯·SVG 배지 동기화
docsync sync .

# 원시 재파싱·슬롯·배지·필수 문서 매트릭스·README 5단 요약·표·상대 링크 일괄 검증
docsync check . --strict

# 문서 매트릭스 및 README 포맷 린트만 실행
docsync lint . --strict

# docsync 자체 전체 품질 게이트 실행 (Python 3.9/3.14 · ruff · source-header · fitness · cli-audit)
make check
```

---

## 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 저장소마다 필수 문서 누락·미작성 방치·`README.md` 형식 불일치가 반복되며, 정규식 코드 추출과 산문 숫자 추측은 구문 변화에 취약했습니다. |
| **2. 어떻게 동작하는가 (`How`)** | `.docsync.json` (`schema_version: 2`)의 `project_type`·`documents` 선언을 받아 필수 문서 존재·스텁 차단·`README.md` 5단 요약 및 링크 연결을 결정론적으로 검증하고, 수치는 오직 구조화 원시 `XML`/`JSON` 산출물에서만 파싱해 슬롯·배지·허브에 주입합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | `make check`로 Python 3.9/3.14 `unittest`, `arch-fitness --strict`, `cli-audit --strict`, `ruff`, `source-header --strict`, `gitleaks`, `actionlint` 및 `docsync check . --strict` 통과(`findings: 0`)로 확인합니다. |
| **4. 적용 경계 및 한계 (`Limit`)** | 문서 본문의 기술적 진위는 기계 포맷 검사 범위 밖이며, `YAML` 7필드 머리말은 `source-header`에, 저장소 전체 비밀 감사는 `gitleaks`에 위임합니다. 엔진 본체는 `AGPL-3.0-only`, 생성 산출물은 `CC0-1.0`([LICENSE-OUTPUT-GRANT.md](LICENSE-OUTPUT-GRANT.md))입니다. |
