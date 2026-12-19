# ---
# title: test-cli-contract
# description: docsync CLI-01~CLI-09 블랙박스 계약·6키 JSON 봉투·NDJSON·BrokenPipe(141)·종단 간 sync/check 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] ~/githubs/bin/docsync 등록 후 cli-audit --strict --help-contract --broken-pipe를 100% 통과하고
#   종단 간 sync → check → 변조 차단이 실제 서브프로세스로 동작하는지 보장해야 한다.
# [동작] docsync.py를 실제 서브프로세스로 호출해 --help, --version, 미지원 플래그, 6키 JSON,
#   닫힌 파이프 종료 코드 141, 종단 간 동기화·검증을 테스트한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_cli_contract.py 통과로 확인한다.
# [한계] macOS/Linux POSIX 파이프 시그널(SIGPIPE) 동작을 전제로 한다.

"""Black-box CLI contract and end-to-end subprocess tests for docsync."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DOCSYNC_BIN = Path(__file__).resolve().parent.parent / "docsync.py"


def _run_cli(*args: str, env_override: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [sys.executable, str(DOCSYNC_BIN), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        check=False,
    )


class TestCliContract(unittest.TestCase):
    """Verify CLI-01..CLI-09 contracts and end-to-end sync/check flow."""

    def test_help_version_and_unknown_flag(self) -> None:
        help_result = _run_cli("--help")
        self.assertEqual(help_result.returncode, 0)
        for heading in ("Usage:", "Examples:", "Commands:", "Options:", "Exit Codes:"):
            self.assertIn(heading, help_result.stdout)
        version_result = _run_cli("--version")
        self.assertEqual(version_result.returncode, 0)
        self.assertIn("docsync ", version_result.stdout)
        bad_flag = _run_cli("--__invalid_flag__")
        self.assertEqual(bad_flag.returncode, 2)
        self.assertNotIn("Traceback", bad_flag.stderr)

    def test_six_key_json_envelope_and_ndjson(self) -> None:
        status_result = _run_cli("status", str(DOCSYNC_BIN.parent), "--json")
        self.assertEqual(status_result.returncode, 0, status_result.stderr)
        envelope = json.loads(status_result.stdout)
        for required_key in ("schema_version", "tool", "command", "verdict", "summary", "items"):
            self.assertIn(required_key, envelope)
        self.assertEqual(envelope["schema_version"], 1)
        self.assertEqual(envelope["tool"], "docsync")
        self.assertEqual(envelope["verdict"], "PASS")
        ndjson_result = _run_cli("schema", "--format", "ndjson")
        self.assertEqual(ndjson_result.returncode, 0)
        lines = [json.loads(line) for line in ndjson_result.stdout.splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 4)

    def test_broken_pipe_exits_141_without_stderr(self) -> None:
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            process = subprocess.run(
                [sys.executable, str(DOCSYNC_BIN), "--help"],
                stdout=write_fd,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
                check=False,
            )
        finally:
            os.close(write_fd)
        self.assertIn(process.returncode, (141, -13))
        self.assertEqual(process.stderr, "")

    def test_end_to_end_sync_check_and_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            (root / "raw").mkdir()
            (root / "raw/gitleaks.json").write_text("[]\n", encoding="utf-8")
            (root / "README.md").write_text(
                "# Demo\n\n"
                "이 저장소는 종단 간 동기화·검증·배지 계약을 검증하는 데모 저장소이며 모든 문서를 포함합니다.\n\n"
                "<!-- ds:secrets -->`stale`<!-- /ds:secrets -->\n",
                encoding="utf-8",
            )
            manifest = {
                "schema_version": 2,
                "repository": "coralstay/e2e-demo",
                "project_type": "meta_ops",
                "documents": {
                    "security": "README.md",
                    "docs_index": "README.md",
                },
                "readme_format": {"check_summary_card": False, "check_sections": False},
                "raw_collectors": [
                    {"id": "gitleaks", "parser": "gitleaks_json", "raw_path": "raw/gitleaks.json", "title": "Gitleaks"}
                ],
                "slots": [
                    {
                        "file": "README.md",
                        "bindings": {
                            "secrets": {
                                "kind": "inline",
                                "template": "`{snapshots.gitleaks.metrics.findings}건`",
                            }
                        },
                    }
                ],
                "badges": [
                    {
                        "output": "docs/badges/secrets.svg",
                        "label": "비밀 유출",
                        "value_template": "{snapshots.gitleaks.metrics.findings}건 PASS",
                        "color": "#1f883d",
                    }
                ],
            }
            (root / ".docsync.json").write_text(json.dumps(manifest), encoding="utf-8")
            sync_result = _run_cli("sync", str(root), "--json")
            self.assertEqual(sync_result.returncode, 0, sync_result.stdout + sync_result.stderr)
            self.assertIn("<!-- ds:secrets -->`0건`<!-- /ds:secrets -->", (root / "README.md").read_text(encoding="utf-8"))
            check_ok = _run_cli("check", str(root), "--strict", "--json")
            self.assertEqual(check_ok.returncode, 0, check_ok.stdout + check_ok.stderr)
            # Introduce drift in README -> check --strict must fail!
            (root / "README.md").write_text(
                "# Demo\n\n<!-- ds:secrets -->`999건`<!-- /ds:secrets -->\n",
                encoding="utf-8",
            )
            check_fail = _run_cli("check", str(root), "--strict", "--json")
            self.assertEqual(check_fail.returncode, 1)


if __name__ == "__main__":
    unittest.main()
