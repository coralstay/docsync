---
title: docsync-security-boundary
description: docsync L0 보안 입출력 커널·위협 모델·라이선스 격리 경계 명세
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# docsync 보안 · 입출력 경계 명세

<!-- [왜] 신뢰할 수 없는 풀 리퀘스트의 .docsync.json이나 원시 XML/JSON 파일이 지속적 통합 환경에서 임의 명령 실행·경로 탈출·비밀 파일 유출을 일으키지 못하도록 보안 불변식을 문서로 고정한다. -->
<!-- [동작] L0 보안 입출력 커널(io_guard.py), 출구 정화(redaction.py), 선언적 매니페스트 허용 목록(manifest.py), 스캐폴딩 비덮어쓰기(O_EXCL) 규칙을 명시한다. -->
<!-- [확인] tests/test_io_guard_and_security.py 및 tests/test_doc_matrix_and_format.py 통과로 검증한다. -->
<!-- [한계] 저장소 전체 비밀 키 전수 감사는 ~/githubs/bin/gitleaks에 위임하며, 본 엔진은 생성 산출물 출구 정화에 집중한다. -->

## 1. 입력·파일시스템 격리 (`io_guard.py`)

- **실행 코드·임의 정규식 금지**: `.docsync.json`에는 허용 목록에 없는 키, 셸 명령, 바이너리 경로, 임의 정규식을 모두 실패 닫힘(`SecurityGuardError`)으로 거부합니다.
- **심볼릭 링크 및 경로 탈출 차단**: 모든 파일 읽기는 `O_NOFOLLOW`와 정규 파일(`S_ISREG`) 검사를 통과해야 하며, 저장소 루트 바깥(`..`) 참조를 차단합니다.
- **격리·민감 경로 차단**: `*.bak`, `.legacy/**`, `.env*`, `credentials.json`, `token.json`, `0600` 소유자 전용 비밀 파일은 읽기와 검증 대상에서 차단합니다.
- **안전 파싱 및 원자적 쓰기**: `XML` 외부 엔티티(`DOCTYPE`/`ENTITY`) 거부, 중복 `JSON` 키 거부, 중첩 깊이 제한을 적용하고, 생성 파일 쓰기는 임시 파일 후 `os.replace`로 원자 교체합니다.
- **스캐폴딩 비덮어쓰기**: `docsync scaffold --write-missing`은 `O_WRONLY | O_CREAT | O_EXCL`로 누락 파일만 생성하며 기존 파일을 덮어쓰지 않습니다.

## 2. 출구 정화 및 라이선스 격리

- 생성되는 `facts.v1.json`, `evidence.v1.json`, `VERIFICATION.md`, `HUB.md`는 쓰기 직전 `redaction.py`로 홈 디렉터리 경로, 러너 경로, 로컬 호스트명, 토큰 패턴 유출을 검사하고 마크다운 표 셀을 이스케이프합니다.
- 엔진 본체는 `AGPL-3.0-only`([LICENSE](../LICENSE))이며, 생성 산출물(`JSON`·마크다운·`SVG`·호출 조각)에는 `CC0-1.0` 예외([LICENSE-OUTPUT-GRANT.md](../LICENSE-OUTPUT-GRANT.md))를 적용합니다.
