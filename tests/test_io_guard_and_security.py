# ---
# title: test-io-guard-and-security
# description: L0 보안 입출력 커널·경로 탈출·심볼릭 링크·격리 파일·XML/JSON 공격·유출 정화 적대적 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 적대적 검증에서 확인된 경로 탈출, 심볼릭 링크 실체화, *.bak/.legacy/비밀 파일 유출,
#   XML DOCTYPE 확장, 중복 JSON 키, 비선언 명령 주입을 단위 테스트로 영구 봉쇄해야 한다.
# [동작] 임시 저장소에 적대적 파일·심볼릭 링크·악성 페이로드를 생성해 SecurityGuardError 차단을 검증한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_io_guard_and_security.py 통과로 확인한다.
# [한계] 파일시스템 권한(0600) 테스트는 POSIX 권한을 지원하는 환경에서 동작한다.

"""Adversarial security unit tests for io_guard, redaction, and manifest."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from docsync_core.io_guard import (
    SecurityGuardError,
    atomic_write_text,
    is_safe_single_filename,
    safe_load_json,
    safe_load_json_text,
    safe_parse_xml_bytes,
    safe_read_text,
)
from docsync_core.manifest import detect_repo_license, load_manifest
from docsync_core.redaction import (
    escape_markdown_cell,
    find_egress_leaks,
    sanitize_public_text,
    validate_single_line_yaml_scalar,
)


class TestIoGuardAndSecurity(unittest.TestCase):
    """Verify fail-closed security invariants of L0 I/O kernel."""

    def test_blocks_quarantined_legacy_and_secret_paths(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            blocked_names = [
                "README.md.bak",
                "docs/.legacy/old.md",
                "docs/old.md.legacy",
                ".env",
                ".env.production",
                "credentials.json",
                "token.json",
                "local/patterns.sh",
                "secrets/private.pem",
            ]
            for rel_name in blocked_names:
                target = root / rel_name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("sensitive\n", encoding="utf-8")
                with self.assertRaises(SecurityGuardError, msg=rel_name):
                    safe_read_text(root, rel_name)
            example_env = root / ".env.example"
            example_env.write_text("PORT=8080\n", encoding="utf-8")
            self.assertEqual(safe_read_text(root, ".env.example"), "PORT=8080\n")

    def test_blocks_parent_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            outer = Path(sandbox)
            repo = outer / "repo"
            repo.mkdir()
            secret = outer / "outside.txt"
            secret.write_text("secret\n", encoding="utf-8")
            (repo / "link.txt").symlink_to(secret)
            link_dir = repo / "sub"
            link_dir.symlink_to(outer)
            with self.assertRaises(SecurityGuardError):
                safe_read_text(repo, "../outside.txt")
            with self.assertRaises(SecurityGuardError):
                safe_read_text(repo, "link.txt")
            with self.assertRaises(SecurityGuardError):
                safe_read_text(repo, "sub/outside.txt")

    def test_blocks_owner_only_0600_files(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            private_file = root / "config.json"
            private_file.write_text('{"secret": true}\n', encoding="utf-8")
            os.chmod(private_file, 0o600)
            with self.assertRaises(SecurityGuardError):
                safe_read_text(root, "config.json")

    def test_safe_single_filename_validation(self) -> None:
        self.assertTrue(is_safe_single_filename("01-backend.md"))
        for unsafe in ("../CLAUDE.md", "sub/file.md", "..", ".", "", "a\\b.md"):
            self.assertFalse(is_safe_single_filename(unsafe))

    def test_blocks_xml_doctype_and_duplicate_json_keys(self) -> None:
        doctype_xml = b'<!DOCTYPE foo [<!ENTITY x "boom">]><root>&x;</root>'
        with self.assertRaises(SecurityGuardError):
            safe_parse_xml_bytes(doctype_xml)
        jacoco_ok = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">'
            b'<report name="demo"/>'
        )
        self.assertEqual(safe_parse_xml_bytes(jacoco_ok).tag, "report")
        jacoco_evil = (
            b'<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd" '
            b'[<!ENTITY x "boom">]><report/>'
        )
        with self.assertRaises(SecurityGuardError):
            safe_parse_xml_bytes(jacoco_evil)
        with self.assertRaises(SecurityGuardError):
            safe_load_json_text('{"status": "FAIL", "status": "PASS"}')
        deep = "[" * 40 + "1" + "]" * 40
        with self.assertRaises(SecurityGuardError):
            safe_load_json_text(deep, max_depth=32)

    def test_manifest_rejects_unknown_executable_fields(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            bad_manifests = [
                '{"schema_version": 1, "repository": "coralstay/demo", "mode": "tool", "shell_command": "id"}\n',
                '{"schema_version": true, "repository": "coralstay/demo", "mode": "tool"}\n',
                '{"schema_version": 1, "repository": "coralstay/demo", "mode": "tool", "live_code": {"pyproject_path": "pyproject.toml"}}\n',
                '{"schema_version": 1, "repository": "coralstay/demo", "mode": "hub", "hub": {"sources": [{"slug": "a", "repository": "coralstay/a", "local_relpath": "../escape"}]}}\n',
            ]
            for payload in bad_manifests:
                (root / ".docsync.json").write_text(payload, encoding="utf-8")
                with self.assertRaises(SecurityGuardError):
                    load_manifest(root)

    def test_license_auto_detection(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            self.assertEqual(detect_repo_license(root), "LicenseRef-UNLICENSED")
            (root / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n", encoding="utf-8")
            self.assertEqual(detect_repo_license(root), "GPL-2.0-only")
            (root / "LICENSE").write_text("Apache License\nVersion 2.0, January 2004\n", encoding="utf-8")
            self.assertEqual(detect_repo_license(root), "Apache-2.0")
            (root / "LICENSE").write_text("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n", encoding="utf-8")
            self.assertEqual(detect_repo_license(root), "AGPL-3.0-only")

    def test_redaction_egress_leak_and_escaping(self) -> None:
        synthetic_token = "ya29" + "." + "a" * 22
        dirty = (
            "host=M1PRO-13.local path=/Users/alice/githubs/a "
            f"runner=/home/runner/work/o/r/src/x.py token={synthetic_token}"
        )
        leaks = find_egress_leaks(dirty, "facts.v1.json")
        codes = {item.code for item in leaks}
        self.assertIn("LEAK_HOME_PATH", codes)
        self.assertIn("LEAK_RUNNER_PATH", codes)
        self.assertIn("LEAK_LOCAL_HOST", codes)
        self.assertIn("LEAK_GCP_TOKEN", codes)
        cleaned = sanitize_public_text(dirty)
        self.assertEqual(find_egress_leaks(cleaned, "facts.v1.json"), [])
        self.assertEqual(escape_markdown_cell("a | [b](c)\n<img src=x>"), r"a \| \[b\](c) \<img src=x\>")
        with self.assertRaises(ValueError):
            validate_single_line_yaml_scalar("line1\n---\ninjected", "title")

    def test_atomic_write_and_json_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            atomic_write_text(root, "docs/out.json", '{"ok": true}\n')
            self.assertEqual(safe_load_json(root, "docs/out.json"), {"ok": True})


if __name__ == "__main__":
    unittest.main()
