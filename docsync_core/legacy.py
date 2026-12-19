# ---
# title: docsync_core-legacy
# description: 기존 구 포맷 문서를 .legacy/ 디렉터리로 안전하게 아카이브 격리하고 색인을 남기는 모듈
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] docsync 표준 포맷으로 전환할 때 기존 구 리포트·문서를 무작정 삭제하면 이력이 유실되고,
#   그대로 두면 새 문서와 이중화되어 드리프트가 발생한다. .legacy/로 격리 보존해야 한다.
# [동작] 매니페스트의 legacy_sources 경로를 심볼릭 링크 차단 하에 legacy_dir(.legacy/) 아래로
#   보존 복사·이동하고 아카이브 색인 문서를 기록한다(--dry-run 지원).
# [확인] tests/test_tech_stack_and_hub.py에서 드라이런·실제 이관·경로 탈출 차단을 검증한다.
# [한계] 이미 .legacy/에 동일 대상이 있으면 덮어쓰기를 거부(fail-closed)하며 --force 시에만 교체한다.

"""Safe archival of pre-docsync legacy documentation into .legacy/."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from docsync_core.io_guard import (
    SecurityGuardError,
    atomic_write_text,
    has_symlink_under_root,
    is_blocked_relative_path,
    resolve_under_root,
)
from docsync_core.models import DocsyncManifest
from docsync_core.redaction import escape_markdown_cell, validate_single_line_yaml_scalar


def _assert_safe_directory_tree(source_path: Path) -> None:
    for entry in source_path.rglob("*"):
        if entry.is_symlink():
            raise SecurityGuardError(f"Symlink blocked inside legacy source: {entry.name}")
        rel_str = entry.relative_to(source_path).as_posix()
        if is_blocked_relative_path(rel_str):
            raise SecurityGuardError(f"Blocked file inside legacy source: {rel_str}")


def _copy_or_move_path(source_path: Path, dest_path: Path, *, move: bool, force: bool) -> None:
    if dest_path.exists() and force:
        if dest_path.is_dir():
            shutil.rmtree(dest_path)
        else:
            dest_path.unlink()
    if source_path.is_dir():
        _assert_safe_directory_tree(source_path)
        shutil.copytree(source_path, dest_path, symlinks=True)
        if move:
            shutil.rmtree(source_path)
        return
    shutil.copy2(source_path, dest_path, follow_symlinks=False)
    if move:
        source_path.unlink()


def _archive_single_entry(
    repo_root: Path,
    source_rel: str,
    legacy_dir_rel: str,
    *,
    move: bool,
    force: bool,
    dry_run: bool,
) -> dict[str, Any]:
    source_path = resolve_under_root(repo_root, source_rel)
    if not source_path.exists():
        return {"source": source_rel, "status": "SKIPPED_MISSING", "destination": ""}
    dest_rel = f"{legacy_dir_rel.rstrip('/')}/{source_rel.lstrip('/')}"
    dest_path = resolve_under_root(repo_root, dest_rel, allow_legacy=True)
    if dest_path.exists() and not force:
        return {"source": source_rel, "status": "SKIPPED_EXISTS", "destination": dest_rel}
    if dry_run:
        action = "WOULD_MOVE" if move else "WOULD_COPY"
        return {"source": source_rel, "status": action, "destination": dest_rel}
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if has_symlink_under_root(repo_root.resolve(), dest_path):
        raise SecurityGuardError(f"Symlink detected at legacy destination: {dest_rel}")
    _copy_or_move_path(source_path, dest_path, move=move, force=force)
    return {"source": source_rel, "status": "MOVED" if move else "COPIED", "destination": dest_rel}


def _render_legacy_readme(manifest: DocsyncManifest, records: list[dict[str, Any]]) -> str:
    safe_repo = validate_single_line_yaml_scalar(manifest.repository, "repository")
    safe_license = validate_single_line_yaml_scalar(manifest.repo_license, "license")
    primary_json = manifest.hub_summary_output if manifest.mode == "hub" else manifest.facts_output
    primary_doc = manifest.hub_output_doc if manifest.mode == "hub" else manifest.verification_doc
    lines = [
        "---",
        "title: legacy-docs-archive",
        f"description: '{safe_repo} docsync 표준 문서 포맷 v1 전환 이전 구 문서 아카이브 색인'",
        "authors: [coralstay, ai-antigravity]",
        f"license: {safe_license}",
        "status: draft",
        "created_date: '2026-12-19'",
        "updated_date: '2026-12-19'",
        "---",
        "",
        f"# Legacy Documentation Archive (`{escape_markdown_cell(safe_repo)}`)",
        "",
        "> 이 디렉터리(`.legacy/`)는 `docsync` 표준 문서 포맷 v1 전환 이전의 구(Legacy) 문서를 읽기 전용으로 보존하는 아카이브입니다.",
        f"> 현행 정본 문서는 `{escape_markdown_cell(primary_json)}` 및 `{escape_markdown_cell(primary_doc)}`에서 관리됩니다.",
        "",
        "| 원본 경로 | 아카이브 경로 | 상태 |",
        "| :--- | :--- | :---: |",
    ]
    for record in records:
        src = escape_markdown_cell(str(record["source"]))
        dest = escape_markdown_cell(str(record["destination"] or "-"))
        status = escape_markdown_cell(str(record["status"]))
        lines.append(f"| `{src}` | `{dest}` | `{status}` |")
    lines.append("")
    return "\n".join(lines)


def archive_legacy_docs(
    repo_root: Path,
    manifest: DocsyncManifest,
    *,
    move: bool = False,
    force: bool = False,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Archive configured pre-docsync legacy documents under manifest.legacy_dir."""
    records: list[dict[str, Any]] = []
    for source_rel in manifest.legacy_sources:
        record = _archive_single_entry(
            repo_root,
            source_rel,
            manifest.legacy_dir,
            move=move,
            force=force,
            dry_run=dry_run,
        )
        records.append(record)
    if records and not dry_run:
        index_rel = f"{manifest.legacy_dir.rstrip('/')}/README.md"
        index_exists = (repo_root / index_rel).is_file()
        any_written = any(item["status"] in {"COPIED", "MOVED"} for item in records)
        if any_written or force or not index_exists:
            atomic_write_text(
                repo_root,
                index_rel,
                _render_legacy_readme(manifest, records),
                allow_legacy=True,
            )
    return records
