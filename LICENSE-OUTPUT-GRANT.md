---
title: docsync-output-grant
description: docsync 엔진이 생성하는 사실 원장(JSON)·마크다운 문서·SVG 배지 및 호출 워크플로 조각에 대한 CC0-1.0 출력 허용 선언
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# 출력물 및 호출 보일러플레이트 허용 선언 (`CC0-1.0 Output Grant`)

`coralstay/docsync` 엔진 본체(Python 소스코드·테스트·복합 액션 정의)는 **`AGPL-3.0-only`** 라이선스를 따릅니다([`LICENSE`](./LICENSE)).

단, `Apache-2.0` · `MIT` · `GPL-2.0-only` 등 다양한 라이선스를 가진 소비자 저장소에서 `docsync`를 **외부 명령줄 인터페이스 프로세스**로 안전하게 실행하고 결과물만 저장소에 커밋할 수 있도록, 저작권자는 아래 산출물에 대해 **퍼블릭 도메인 헌정(`CC0-1.0 Universal`)**을 명시적으로 부여합니다.

1. `docsync`가 생성·갱신하는 사실 원장(`facts.v1.json`, `evidence.v1.json`)
2. `docsync`가 생성·주입하는 마크다운 문서, 마커 슬롯 블록 및 표 조각
3. `docsync`가 생성하는 오프라인 결정론적 `SVG` 배지 파일
4. 소비자 저장소가 `docsync` 복합 액션(`uses: coralstay/docsync/actions/...@<40자리-SHA>`)을 호출하기 위해 작성하는 `.docsync.json` 매니페스트 및 얇은 GitHub Actions 호출 워크플로 조각

## 라이선스 격리 원칙

- 소비자 저장소는 `docsync` Python 소스코드를 내부에 복사·임포트하거나 앱/컨테이너 런타임 의존성(`pkg:pypi/` 등)에 포함하지 않습니다.
- `docsync`가 생성하는 문서의 YAML 머리말 `license:` 필드는 항상 대상 저장소 루트 `LICENSE` 파일의 라이선스를 자동 승계합니다.
