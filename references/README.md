---
title: docsync-references
description: docsync 구현과 계약 검증에 직접 적용된 표준 규격 및 내부 참고 자료 목록
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# docsync 참고 규격 및 출처

<!-- [왜] docsync의 마크다운 파싱, JSON Schema 계약, 오프라인 SVG 대비율, 명령줄 인터페이스 규칙이 어떤 표준 규격에 근거하는지 추적 가능하게 남긴다. -->
<!-- [동작] docsync 코드와 테스트가 직접 구현·검증하는 외부 표준 5종과 내부 워크스페이스 계약 2종을 정리한다. -->
<!-- [확인] schemas/*.json, docsync_core/svg_badge.py, tests/test_cli_contract.py 및 cli-audit --strict 통과로 확인한다. -->
<!-- [한계] 구현에 직접 반영되지 않은 개념적 문헌은 수록하지 않는다. -->

## 1. 적용 외부 표준 규격

| 영역 | 표준 규격 | 적용 모듈 |
| :--- | :--- | :--- |
| **JSON 데이터 교환** | `RFC 8259` (JavaScript Object Notation) | `docsync_core/io_guard.py`, `docsync_core/render_cli.py` |
| **스키마 계약** | `JSON Schema Draft 2020-12` | `schemas/*.schema.json` |
| **마크다운 구문 경계** | `CommonMark 0.31.2` (펜스·인라인 코드 보호) | `docsync_core/markdown_slots.py`, `docsync_core/readme_format.py` |
| **배지 색상 접근성** | `W3C WCAG 2.1` (명도 대비 `>= 4.5:1`) | `docsync_core/svg_badge.py` |
| **파일 안전성 · 종료 코드** | `POSIX.1` (`O_NOFOLLOW`, `O_EXCL`, `SIGINT 130`, `SIGPIPE 141`) | `docsync_core/io_guard.py`, `docsync_core/cli.py` |

## 2. 워크스페이스 내부 계약

- **명령줄 블랙박스 계약 (`CLI-01` ~ `CLI-09`)**: `dev-tools/engineering-baselines` (`cli-audit`, `cli-catalog`)
- **소스·문서 머리말 7필드 및 4절 주석 규약**: `dev-tools/source-header` (`source-header lint --strict`)
