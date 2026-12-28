---
title: docsync
description: 외부 의존성 없는 오프라인 결정론적 프로젝트 유형별 문서 매트릭스·통일 README 가독성 포맷 검증·스캐폴딩·사실 원장·SVG 배지 엔진
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-28'
---

# docsync

- **소개**: 외부 패키지 없이 Python 3.9 이상 표준 라이브러리만으로 프로젝트 유형(`T1`~`T7`)별 필수 문서 누락·미작성 여부와 통일된 `README.md` 가독성 포맷(5단 요약·5절 골격·이모지 금지·220줄 상한)을 검증하고, 구조화 원시 산출물(`XML`/`JSON`) 기반 사실 원장·배지·허브를 유지하는 문서 작성·검증 엔진입니다.
- **실측 · 특징**: Python 3.9·3.14 `unittest` 통과, `arch-fitness --strict 0건`, `cli-audit 9/9 PASS`, `ruff`·`source-header`·`gitleaks`·`actionlint 0건`, 정규식 코드 추출 및 산문 숫자 추측 `0건`.
- **설치 · CLI**: `~/githubs/bin/docsync` (`status` · `sync` · `check` · `lint` · `audit-numbers` · `scaffold` · `badges` · `hub` · `archive-legacy` · `schema`) · [JSON Schema 계약 (`schemas/`)](schemas/)
- **설계 · 운영 문서**: [표준 문서 포맷 정본 (`DOCUMENT_FORMAT_SPEC.md`)](docs/DOCUMENT_FORMAT_SPEC.md) · [CLI 계약·스키마 (`schemas/`)](schemas/) · [지속적 통합 (`ci.yml`)](.github/workflows/ci.yml) · [보안 경계 (`SECURITY_BOUNDARY.md`)](docs/SECURITY_BOUNDARY.md) · [전체 문서 (`docs/`)](docs/) · [기술 스택 8종 추적 허브](docs/tech-stack/README.md)
- **실측 · 근거**: [자체 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [참고 규격 (`references/README.md`)](references/README.md) · [출력물 라이선스 예외 (`LICENSE-OUTPUT-GRANT.md`)](LICENSE-OUTPUT-GRANT.md)

[![문서일치](docs/badges/status.svg)](docs/docsync/VERIFICATION.md)
[![라이선스](docs/badges/license.svg)](LICENSE-OUTPUT-GRANT.md)

<!-- docsync:start id="docsync.summary" -->
> **단일 정본 자체 검증 요약 (`docsync v2`)**: 종합 판정 **`PASS`** · 라이선스 **`AGPL-3.0-only`** (출력물 `CC0-1.0`) · 오프라인 Python 3.9+ 표준 라이브러리 전용 — [자체 검증 메타 리포트](docs/docsync/VERIFICATION.md) · [표준 문서 포맷 명세](docs/DOCUMENT_FORMAT_SPEC.md)
<!-- docsync:end id="docsync.summary" -->

---

## 1. 핵심 구조

```mermaid
flowchart LR
    Manifest[".docsync.json (v2)<br/>project_type · documents · raw_collectors"] --> L0
    Docs["저장소 문서<br/>README.md · docs/ · references/"] --> L0
    Raw["원시 산출물 (XML/JSON)<br/>JUnit · JaCoCo · PIT · pytest · eBPF SLA"] --> L0

    subgraph Engine["docsync v2.1 오프라인 결정론 엔진 (Python 3.9+ 표준 라이브러리)"]
        L0["L0 보안 입출력 커널<br/>O_NOFOLLOW · *.bak/.legacy 차단"] --> L1["L1 원시 사실 원장<br/>facts.v1.json · evidence.v1.json"]
        L0 --> L2["L2 문서 매트릭스 · README 가독성<br/>T1~T7 필수문서 · 5단요약 · 5절 · 220줄 상한"]
        L1 --> L3["L3 리포트 · 슬롯 · 허브 · SVG 배지<br/>VERIFICATION.md · HUB.md · scaffold(O_EXCL)"]
    end
```

| 계층 | 담당 모듈 | 역할 |
| :--- | :--- | :--- |
| **`L0` 보안 입출력** | `io_guard.py`, `redaction.py`, `manifest.py` | 심볼릭 링크·`*.bak`·`.legacy`·`DOCTYPE`·비밀 파일 차단, 선언 키 허용 목록 검증 |
| **`L1` 원시 사실 원장** | `parsers_xml.py`, `parsers_json.py`, `parsers_systems.py`, `parsers_tracked.py`, `facts.py` | 기계 생성 `XML`/`JSON`·추적 수치 원장(`tracked_values_json`·`json_scalars`) 재파싱 및 `SHA-256` 봉인 |
| **`L2` 포맷 · 매트릭스 · 감사** | `project_types.py`, `doc_matrix.py`, `readme_format.py`, `number_audit.py` | `T1`~`T7` 필수 문서 누락·스텁 차단, `README` 5단 요약·5절 골격·220줄 상한, 슬롯 외 미추적 측정 수치 `WARN` 감사 |
| **`L3` 슬롯 · 배지 · 허브** | `markdown_slots.py`, `reports_render.py`, `svg_badge.py`, `hub.py`, `legacy.py` | 다중 문서 공용 슬롯(`shared_bindings` · `{key:,}`), 오프라인 `WCAG` `SVG` 배지, 제로 트러스트 허브(`HUB.md`), `.legacy/` 보존 |

---

## 2. 저장소 구조

```text
docsync/
├── docsync.py                     # CLI 실행 진입점 (~/githubs/bin/docsync 심볼릭 링크 대상)
├── docsync_core/                  # L0~L3 결정론 엔진 모듈 (Python 3.9+ 표준 라이브러리 전용)
├── schemas/                       # JSON Schema 2020-12 계약 5종 (manifest v1/v2, facts, evidence, hub)
├── actions/                       # GitHub Actions 복합 액션 3종 (check, sync, hub)
├── docs/                          # DOCUMENT_FORMAT_SPEC.md, SECURITY_BOUNDARY.md, badges/, docsync/
├── references/                    # README.md (적용 외부 표준 규격 및 내부 계약 출처)
└── tests/                         # 단위·보안·문서 매트릭스·가독성 포맷·배지·허브·CLI 계약 스위트
```

---

## 3. 빠른 시작

```bash
docsync status . --json                 # 저장소 유형·매니페스트 상태 조회
docsync scaffold . --json               # 유형별 표준 README 5단 요약·5절 초안 제안
docsync scaffold . --write-missing      # 누락 필수 문서 스텁만 기존 파일 비덮어쓰기(O_EXCL) 생성
docsync sync .                          # 원시 사실 원장·표준 리포트·슬롯·SVG 배지 동기화
docsync check . --strict                # 원시 재파싱·문서 매트릭스·README 가독성 일괄 검증
docsync audit-numbers . --json          # 슬롯 바깥의 미추적 측정·집계 수치 WARN 감사
make check                              # Python 3.9/3.14 테스트 · ruff · source-header · fitness · cli-audit
```

---

## 4. 문서 지도

| 문서 | 경로 | 내용 |
| :--- | :--- | :--- |
| **표준 문서 포맷 정본** | [`docs/DOCUMENT_FORMAT_SPEC.md`](docs/DOCUMENT_FORMAT_SPEC.md) | 7개 프로젝트 유형(`T1`~`T7`) 필수 문서 매트릭스, 5단 요약·5절 `README` 규격, 스텁 차단 |
| **보안 · 입출력 경계** | [`docs/SECURITY_BOUNDARY.md`](docs/SECURITY_BOUNDARY.md) | `O_NOFOLLOW`, `O_EXCL`, 경로 탈출·비밀 파일 차단, 출구 정화 |
| **JSON Schema 계약** | [`schemas/`](schemas/) | `manifest v1/v2`, `facts`, `evidence`, `hub-summary` 스키마 5종 |
| **자체 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `facts.v1.json` 기반 표준 검증 요약 |
| **지속적 통합 워크플로** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Python 3.9/3.12 테스트 및 자체 도그푸딩 게이트 |
| **참고 규격 및 출처** | [`references/README.md`](references/README.md) | `RFC 8259`, `JSON Schema 2020-12`, `CommonMark`, `WCAG 2.1`, `POSIX.1`, `CLI-01~09` |
| **전체 문서 디렉터리** | [`docs/`](docs/) | 규격·보안·배지·도그푸딩 산출물 전체 |
| **기술 스택 추적 허브** | [`docs/tech-stack/README.md`](docs/tech-stack/README.md) | 8종 기술 스택·공식 문서·표준/오픈소스 추적 지도 |

---

## 5. 적용 경계 및 라이선스

- **적용 경계**: 문서의 존재·최소 구조·`README.md` 연결·원시 산출물 일치를 검증하며, 본문 서술의 기술적 진위는 적대적 감사로 분리합니다. `YAML` 7필드 머리말은 `source-header`, 저장소 전체 비밀 감사는 `gitleaks`에 위임합니다.
- **라이선스**: 엔진 본체 `AGPL-3.0-only`([LICENSE](LICENSE)), 생성 산출물(`JSON`·마크다운·`SVG`·호출 조각) `CC0-1.0`([LICENSE-OUTPUT-GRANT.md](LICENSE-OUTPUT-GRANT.md)).
