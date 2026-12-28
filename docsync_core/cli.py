# ---
# title: docsync_core-cli
# description: docsync 명령줄 인터페이스 파서 및 실행 진입점(CLI-01~CLI-09 완전 준수)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-28'
# ---
# [왜] 사람·지속적 통합·에이전트가 동일한 표준 6절 도움말·종료 코드(0/1/2/130/141)·
#   6키 JSON 봉투 계약으로 docsync를 호출할 수 있어야 한다.
# [동작] 하위 명령(status·sync·check·lint·scaffold·badges·hub·archive-legacy·schema)을 파싱해
#   commands 모듈로 위임하고 render_cli로 출력한다.
# [확인] tests/test_cli_contract.py 및 cli-audit --strict --help-contract --broken-pipe로 검증한다.
# [한계] 표준 입력 파이프(--from-stdin)는 향후 확장 대상이며 현재는 대상 저장소 경로 인자를 받는다.

"""Driving CLI adapter for docsync complying with CLI-01..CLI-09."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from docsync_core import DOCSYNC_VERSION
from docsync_core.commands import (
    CommandOutcome,
    run_archive_legacy,
    run_audit_numbers,
    run_badges,
    run_check,
    run_hub,
    run_lint,
    run_scaffold,
    run_schema,
    run_status,
    run_sync,
)
from docsync_core.io_guard import SecurityGuardError
from docsync_core.render_cli import emit_output, silence_broken_pipe

PACKAGE_ROOT = Path(__file__).resolve().parent.parent

HELP_TEXT = """docsync - offline deterministic documentation format, matrix, and facts engine

Usage:
  docsync <command> [path] [options]

Examples:
  docsync status . --json
  docsync sync .
  docsync check . --strict --json
  docsync lint . --strict
  docsync audit-numbers . --json
  docsync scaffold . --json
  docsync badges . --check
  docsync hub . --workspace-root .. --check
  docsync archive-legacy . --dry-run
  docsync schema --json

Commands:
  status          Inspect repository .docsync.json readiness (read-only)
  sync            Build facts.v1.json, render canonical docs, inject slots, generate SVG badges
  check           Verify raw re-parse integrity, slots, badges, document matrix, and README format
  lint            Run deterministic README 5-part format, table, relative-link, and doc-matrix checks
  audit-numbers   Audit Markdown files for untracked numeric measurement claims outside slots (WARN)
  scaffold        Propose canonical README 5-part skeleton and optionally create missing doc stubs
  badges          Generate or verify offline deterministic SVG badges
  hub             Aggregate or verify cross-repository zero-trust verification hub
  archive-legacy  Archive pre-docsync documents safely under .legacy/
  schema          List bundled JSON Schema 2020-12 contracts

Options:
  -h, --help                 Show this standard 6-section help message and exit 0
  -V, --version              Show tool name and SemVer version and exit 0
  --format text|json|ndjson  Select output format (default: text)
  --json                     Shortcut for --format json (6-key cli-envelope.v1)
  --strict                   Treat warnings as failures (exit 1)
  --check                    Verify outputs without modifying disk (badges/hub)
  --write-missing            Create missing doc stubs exclusively (O_EXCL) during scaffold
  --dry-run                  Preview archive-legacy operations without modifying disk
  --move                     Move instead of copy during archive-legacy
  --force                    Overwrite existing .legacy archive target
  --workspace-root PATH      Parent directory of downstream repositories for hub
  --git-show                 Read downstream facts via git show HEAD in hub mode
  --commit-sha SHA           Optional observed commit SHA recorded in evidence.v1.json
  --observed-date YYYY-MM-DD Optional observed date recorded in evidence.v1.json
  --files PATH [PATH ...]    Explicit Markdown paths for audit-numbers

Exit Codes:
  0    Success or all consistency checks passed
  1    Consistency drift, integrity failure, or security guard violation
  2    Invalid CLI usage, unknown option, or missing repository path
  130  Interrupted by user (SIGINT)
  141  Downstream pipe closed early (SIGPIPE)

Environment:
  NO_COLOR  Respected unconditionally (output never emits ANSI escape sequences)
"""


def _add_shared_flags(parser: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    default_fmt = argparse.SUPPRESS if suppress_defaults else "text"
    default_bool = argparse.SUPPRESS if suppress_defaults else False
    parser.add_argument(
        "--format", dest="output_format", choices=("text", "json", "ndjson"), default=default_fmt
    )
    parser.add_argument("--json", dest="json_flag", action="store_true", default=default_bool)
    parser.add_argument("--strict", action="store_true", default=default_bool)


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser with standard help, version, and subcommands."""
    parser = argparse.ArgumentParser(prog="docsync", add_help=False)
    parser.add_argument("-h", "--help", dest="show_help", action="store_true")
    parser.add_argument("-V", "--version", action="version", version=f"docsync {DOCSYNC_VERSION}")
    _add_shared_flags(parser, suppress_defaults=False)
    sub = parser.add_subparsers(dest="subcommand")

    for name in ("status", "check", "lint"):
        child = sub.add_parser(name, add_help=False)
        child.add_argument("path", nargs="?", default=".")
        child.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
        _add_shared_flags(child, suppress_defaults=True)

    audit_parser = sub.add_parser("audit-numbers", add_help=False)
    audit_parser.add_argument("path", nargs="?", default=".")
    audit_parser.add_argument("--files", nargs="+", default=[])
    audit_parser.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
    _add_shared_flags(audit_parser, suppress_defaults=True)

    scaffold_parser = sub.add_parser("scaffold", add_help=False)
    scaffold_parser.add_argument("path", nargs="?", default=".")
    scaffold_parser.add_argument("--write-missing", action="store_true")
    scaffold_parser.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
    _add_shared_flags(scaffold_parser, suppress_defaults=True)

    sync_parser = sub.add_parser("sync", add_help=False)
    sync_parser.add_argument("path", nargs="?", default=".")
    sync_parser.add_argument("--commit-sha", default="")
    sync_parser.add_argument("--observed-date", default="")
    sync_parser.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
    _add_shared_flags(sync_parser, suppress_defaults=True)

    badges_parser = sub.add_parser("badges", add_help=False)
    badges_parser.add_argument("path", nargs="?", default=".")
    badges_parser.add_argument("--check", dest="check_only", action="store_true")
    badges_parser.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
    _add_shared_flags(badges_parser, suppress_defaults=True)

    hub_parser = sub.add_parser("hub", add_help=False)
    hub_parser.add_argument("path", nargs="?", default=".")
    hub_parser.add_argument("--workspace-root", type=Path, default=None)
    hub_parser.add_argument("--check", dest="check_only", action="store_true")
    hub_parser.add_argument("--git-show", action="store_true")
    hub_parser.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
    _add_shared_flags(hub_parser, suppress_defaults=True)

    legacy_parser = sub.add_parser("archive-legacy", add_help=False)
    legacy_parser.add_argument("path", nargs="?", default=".")
    legacy_parser.add_argument("--move", action="store_true")
    legacy_parser.add_argument("--force", action="store_true")
    legacy_parser.add_argument("--dry-run", action="store_true")
    legacy_parser.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
    _add_shared_flags(legacy_parser, suppress_defaults=True)

    schema_parser = sub.add_parser("schema", add_help=False)
    schema_parser.add_argument("-h", "--help", dest="show_help", action="store_true", default=argparse.SUPPRESS)
    _add_shared_flags(schema_parser, suppress_defaults=True)
    return parser


def _dispatch_simple_command(
    command: str, repo_root: Path, parsed: argparse.Namespace
) -> CommandOutcome | None:
    if command == "status":
        return run_status(repo_root)
    if command == "check":
        return run_check(repo_root, strict=bool(parsed.strict))
    if command == "lint":
        return run_lint(repo_root, strict=bool(parsed.strict))
    if command == "audit-numbers":
        file_args = tuple(str(item) for item in (parsed.files or ()))
        return run_audit_numbers(repo_root, explicit_files=file_args, strict=bool(parsed.strict))
    if command == "scaffold":
        return run_scaffold(repo_root, write_missing=bool(parsed.write_missing))
    if command == "badges":
        return run_badges(repo_root, check_only=bool(parsed.check_only))
    return None


def _dispatch(parsed: argparse.Namespace) -> CommandOutcome:
    command = str(parsed.subcommand)
    if command == "schema":
        return run_schema(PACKAGE_ROOT)
    repo_root = Path(parsed.path).expanduser().resolve()
    if not repo_root.is_dir():
        raise FileNotFoundError(f"Repository path not found: {repo_root}")
    simple_result = _dispatch_simple_command(command, repo_root, parsed)
    if simple_result is not None:
        return simple_result
    if command == "sync":
        return run_sync(
            repo_root,
            observed_commit_sha=str(parsed.commit_sha),
            observed_date=str(parsed.observed_date),
        )
    if command == "hub":
        workspace = (parsed.workspace_root or repo_root.parent).expanduser().resolve()
        return run_hub(
            repo_root,
            workspace,
            check_only=bool(parsed.check_only),
            use_git_show=bool(parsed.git_show),
        )
    return run_archive_legacy(
        repo_root,
        move=bool(parsed.move),
        force=bool(parsed.force),
        dry_run=bool(parsed.dry_run),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Execute docsync CLI with clean exit codes 0/1/2/130/141."""
    parser = build_parser()
    try:
        parsed = parser.parse_args(argv)
        if getattr(parsed, "show_help", False):
            sys.stdout.write(HELP_TEXT)
            sys.stdout.flush()
            return 0
        if not parsed.subcommand:
            parser.error("Provide a subcommand (try --help)")
        output_format = "json" if getattr(parsed, "json_flag", False) else parsed.output_format
        verdict, summary, items, exit_code = _dispatch(parsed)
        emit_output(output_format, str(parsed.subcommand), verdict, summary, items)
        return exit_code
    except SystemExit as exit_signal:
        try:
            sys.stdout.flush()
        except BrokenPipeError:
            silence_broken_pipe()
            return 141
        return exit_signal.code if isinstance(exit_signal.code, int) else 2
    except BrokenPipeError:
        silence_broken_pipe()
        return 141
    except KeyboardInterrupt:
        return 130
    except SecurityGuardError as guard_error:
        sys.stderr.write(f"docsync: security error: {guard_error}\n")
        return 1
    except FileNotFoundError as missing_error:
        sys.stderr.write(f"docsync: error: {missing_error}\n")
        return 2
    except ValueError as value_error:
        sys.stderr.write(f"docsync: error: {value_error}\n")
        return 1
