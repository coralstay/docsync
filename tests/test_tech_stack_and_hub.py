# ---
# title: test-tech-stack-and-hub
# description: 기술 스택 경로 탈출 차단·매니페스트 역커버리지·제로 트러스트 허브·.legacy 아카이브 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] catalog.json 파일명 탈출(../../CLAUDE.md), 이동 브랜치 참조, 허브 마크다운 인젝션·
#   의미적 무변경 멱등성, 그리고 기존 문서 .legacy 아카이브 동작을 회귀 테스트로 고정해야 한다.
# [동작] 임시 워크스페이스에 기술 스택·하위 저장소·구 문서를 구성해 차단·렌더링·아카이브를 검증한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_tech_stack_and_hub.py 통과로 확인한다.
# [한계] 원격 GitHub 네트워크 호출 없이 로컬 워크스페이스 격리 환경에서만 테스트한다.

"""Unit tests for tech-stack renderer, zero-trust hub, and legacy archiver."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from docsync_core.commands import run_check
from docsync_core.hub import sync_or_check_hub
from docsync_core.legacy import archive_legacy_docs
from docsync_core.manifest import load_manifest
from docsync_core.tech_stack import sync_or_check_tech_stack, validate_tech_stack_catalog


class TestTechStackAndHub(unittest.TestCase):
    """Verify tech-stack safety, zero-trust hub aggregation, and legacy archival."""

    def test_tech_stack_blocks_filename_traversal_and_moving_refs(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "docs/tech-stack").mkdir(parents=True)
            catalog = {
                "schema_version": 1,
                "repo": "coralstay/demo",
                "updated_date": "2026-12-19",
                "domains": [{"id": "bad", "title": "Bad", "filename": "../../CLAUDE.md"}],
                "technologies": [
                    {"id": "t1", "name": "Tool", "domain": "bad", "oss_ref": "main", "used_in": []}
                ],
            }
            (root / "docs/tech-stack/catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
            _, findings = validate_tech_stack_catalog(root, "docs/tech-stack/catalog.json")
            codes = {item.code for item in findings}
            self.assertIn("TECH_UNSAFE_FILENAME", codes)
            self.assertIn("TECH_MOVING_REF", codes)

    def test_tech_stack_sync_and_check_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "LICENSE").write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
            (root / "docs/tech-stack").mkdir(parents=True)
            (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
            catalog = {
                "schema_version": 1,
                "repo": "coralstay/demo",
                "updated_date": "2026-12-19",
                "domains": [{"id": "core", "title": "Core", "filename": "01-core.md"}],
                "technologies": [
                    {
                        "id": "python",
                        "name": "Python",
                        "version": "3.14",
                        "domain": "core",
                        "oss_ref": "v3.14.0",
                        "used_in": ["app.py"],
                    }
                ],
            }
            (root / "docs/tech-stack/catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
            manifest_data = {
                "schema_version": 1,
                "repository": "coralstay/demo",
                "mode": "service",
                "tech_stack": {"catalog_path": "docs/tech-stack/catalog.json", "out_dir": "docs/tech-stack"},
            }
            (root / ".docsync.json").write_text(json.dumps(manifest_data), encoding="utf-8")
            manifest = load_manifest(root)
            self.assertEqual(sync_or_check_tech_stack(root, manifest, check_only=False), [])
            self.assertEqual(sync_or_check_tech_stack(root, manifest, check_only=True), [])
            readme = (root / "docs/tech-stack/README.md").read_text(encoding="utf-8")
            self.assertIn("license: Apache-2.0", readme)

    def test_zero_trust_hub_escapes_markdown_and_is_timestamp_free(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            workspace = Path(sandbox)
            downstream = workspace / "demo-service"
            (downstream / "docs/docsync").mkdir(parents=True)
            downstream_facts = {
                "schema_version": 1,
                "repository": "coralstay/demo-service",
                "license": "Apache-2.0",
                "overall_status": "PASS",
                "live_code": {},
                "snapshots": [
                    {
                        "id": "junit",
                        "kind": "test_suite.v1",
                        "title": "JUnit | [phish](https://evil.test) <img src=x>",
                        "status": "PASS",
                        "metrics": {"tests": 10, "passed": 10, "suites": 2},
                    }
                ],
            }
            (downstream / "docs/docsync/facts.v1.json").write_text(
                json.dumps(downstream_facts), encoding="utf-8"
            )
            hub_repo = workspace / ".github-profile"
            hub_repo.mkdir()
            (hub_repo / "LICENSE").write_text("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n", encoding="utf-8")
            (hub_repo / "README.md").write_text(
                "# coralstay\n\n"
                "- [통합 허브](docs/docsync/HUB.md) · [문서](docs/docsync/HUB.md)\n",
                encoding="utf-8",
            )
            hub_manifest = {
                "schema_version": 2,
                "repository": "coralstay/coralstay",
                "project_type": "profile_hub",
                "documents": {
                    "verification_hub": "docs/docsync/HUB.md",
                    "docs_index": "docs/docsync/HUB.md",
                },
                "hub": {
                    "output_doc": "docs/docsync/HUB.md",
                    "summary_output": "docs/docsync/hub-summary.v1.json",
                    "sources": [
                        {
                            "slug": "demo-service",
                            "repository": "coralstay/demo-service",
                            "facts_relpath": "docs/docsync/facts.v1.json",
                        }
                    ],
                },
            }
            (hub_repo / ".docsync.json").write_text(json.dumps(hub_manifest), encoding="utf-8")
            manifest = load_manifest(hub_repo)
            _, findings = sync_or_check_hub(hub_repo, workspace, manifest, check_only=False)
            self.assertEqual(findings, [])
            hub_md = (hub_repo / "docs/docsync/HUB.md").read_text(encoding="utf-8")
            self.assertNotIn("[phish](https://evil.test)", hub_md)
            self.assertIn(r"\[phish\](https://evil.test)", hub_md)
            _, check_findings = sync_or_check_hub(hub_repo, workspace, manifest, check_only=True)
            self.assertEqual(check_findings, [])
            verdict, _, offline_items, code = run_check(hub_repo, strict=True)
            self.assertEqual((verdict, code, offline_items), ("PASS", 0, []))
            # Tampering unrendered live_code in hub-summary.v1.json must fail HUB_DIGEST_MISMATCH
            summary_file = hub_repo / "docs/docsync/hub-summary.v1.json"
            original_summary = summary_file.read_text(encoding="utf-8")
            forged = json.loads(original_summary)
            forged["repositories"][0]["live_code"] = {"tampered": "0.0.1"}
            summary_file.write_text(json.dumps(forged, sort_keys=True), encoding="utf-8")
            tamper_v, _, tamper_items, tamper_code = run_check(hub_repo, strict=True)
            self.assertEqual((tamper_v, tamper_code), ("FAIL", 1))
            self.assertEqual(tamper_items[0]["code"], "HUB_DIGEST_MISMATCH")
            summary_file.write_text(original_summary, encoding="utf-8")
            # Tampering HUB.md body must fail HUB_DOC_DRIFT
            (hub_repo / "docs/docsync/HUB.md").write_text(hub_md + "\ntampered\n", encoding="utf-8")
            bad_verdict, _, bad_items, bad_code = run_check(hub_repo, strict=True)
            self.assertEqual((bad_verdict, bad_code), ("FAIL", 1))
            self.assertEqual(bad_items[0]["code"], "HUB_DOC_DRIFT")

    def test_archive_legacy_dry_run_and_copy(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "docs/reports").mkdir(parents=True)
            (root / "docs/reports/OLD.md").write_text("# old\n", encoding="utf-8")
            manifest_data = {
                "schema_version": 1,
                "repository": "coralstay/demo",
                "mode": "service",
                "legacy_dir": "docs/.legacy",
                "legacy_sources": ["docs/reports/OLD.md"],
            }
            (root / ".docsync.json").write_text(json.dumps(manifest_data), encoding="utf-8")
            manifest = load_manifest(root)
            preview = archive_legacy_docs(root, manifest, dry_run=True)
            self.assertEqual(preview[0]["status"], "WOULD_COPY")
            self.assertFalse((root / "docs/.legacy/docs/reports/OLD.md").exists())
            archived = archive_legacy_docs(root, manifest, move=False, dry_run=False)
            self.assertEqual(archived[0]["status"], "COPIED")
            self.assertTrue((root / "docs/.legacy/docs/reports/OLD.md").is_file())
            self.assertTrue((root / "docs/.legacy/README.md").is_file())


if __name__ == "__main__":
    unittest.main()
