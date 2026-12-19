# ---
# title: docsync_core-live-code
# description: 풀 리퀘스트마다 <5초로 실행되는 오프라인 live_code 사실 추출기(버전·@ArchTest·catalog·Makefile·워크플로 SHA)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 주간 스냅샷(snapshot_report)과 달리 매니페스트 버전·@ArchTest 규칙 수·catalog.json 기술 수·
#   Makefile 타깃·워크플로 고정 SHA는 소스 코드에서 즉시 결정론적으로 추출할 수 있으므로
#   풀 리퀘스트 시점에 100% 실시간 문서일치를 강제해야 한다.
# [동작] .docsync.json의 live_code 선언을 읽어 Gradle/package.json/pyproject.toml/Java/catalog/Makefile/
#   GitHub Actions 워크플로에서 정규화된 live_code 사전을 추출한다.
# [확인] tests/test_facts_and_parsers.py에서 실제 매니페스트 픽스처로 검증한다.
# [한계] 주석 처리된 코드나 동적 런타임 버전 오버라이드는 정적 파일 추출 범위를 벗어난다.

"""Fast offline live_code fact extractors for PR-time documentation consistency."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from docsync_core.io_guard import resolve_under_root, safe_load_json, safe_read_text

ARCH_TEST_RE = re.compile(r"^\s*@ArchTest\b", re.MULTILINE)
JAVA_VERSION_RE = re.compile(r"JavaLanguageVersion\.of\((\d+)\)")
SPRING_BOOT_PLUGIN_RE = re.compile(r'id\("org\.springframework\.boot"\)\s+version\s+"([^"]+)"')
GRADLE_DEP_VERSION_RE = re.compile(
    r'["\']([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+):([0-9][A-Za-z0-9._-]*)["\']'
)
PYPROJECT_REQUIRES_RE = re.compile(r'requires-python\s*=\s*"([^"]+)"')
MAKEFILE_TARGET_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*:(?!=)", re.MULTILINE)
WORKFLOW_ACTION_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})")
SEMVER_EXTRACT_RE = re.compile(r"(\d+(?:\.\d+){0,2})")


def _clean_version(raw_spec: str) -> str:
    match = SEMVER_EXTRACT_RE.search(raw_spec)
    return match.group(1) if match else raw_spec.strip()


def _extract_gradle_facts(repo_root: Path, file_list: list[str]) -> dict[str, Any]:
    versions: dict[str, str] = {}
    java_major: int | None = None
    for rel_path in sorted(file_list):
        text = safe_read_text(repo_root, rel_path)
        java_match = JAVA_VERSION_RE.search(text)
        if java_match:
            java_major = int(java_match.group(1))
        boot_match = SPRING_BOOT_PLUGIN_RE.search(text)
        if boot_match:
            versions["spring_boot"] = _clean_version(boot_match.group(1))
        for coord, version in GRADLE_DEP_VERSION_RE.findall(text):
            versions[coord] = _clean_version(version)
    output: dict[str, Any] = {"dependencies": versions}
    if java_major is not None:
        output["java_major"] = java_major
    return output


def _collect_npm_section(deps: Any, versions: dict[str, str]) -> None:
    if not isinstance(deps, dict):
        return
    for package_name, raw_spec in sorted(deps.items()):
        versions[str(package_name)] = _clean_version(str(raw_spec))


def _extract_package_json_facts(repo_root: Path, file_list: list[str]) -> dict[str, str]:
    versions: dict[str, str] = {}
    for rel_path in sorted(file_list):
        data = safe_load_json(repo_root, rel_path)
        if not isinstance(data, dict):
            continue
        _collect_npm_section(data.get("dependencies"), versions)
        _collect_npm_section(data.get("devDependencies"), versions)
    return versions


def _extract_pyproject_facts(repo_root: Path, file_list: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for rel_path in sorted(file_list):
        text = safe_read_text(repo_root, rel_path)
        match = PYPROJECT_REQUIRES_RE.search(text)
        if match:
            result["requires_python"] = match.group(1)
    return result


def _extract_archunit_count(repo_root: Path, file_list: list[str]) -> int:
    total_rules = 0
    for rel_path in sorted(file_list):
        text = safe_read_text(repo_root, rel_path)
        total_rules += len(ARCH_TEST_RE.findall(text))
    return total_rules


def _extract_catalog_facts(repo_root: Path, rel_path: str) -> dict[str, int]:
    data = safe_load_json(repo_root, rel_path)
    if not isinstance(data, dict):
        return {"tech_count": 0, "domain_count": 0}
    entries = data.get("technologies") or data.get("entries") or []
    domains = data.get("domains") or []
    return {
        "tech_count": len(entries) if isinstance(entries, list) else 0,
        "domain_count": len(domains) if isinstance(domains, list) else 0,
    }


def _extract_makefile_targets(repo_root: Path, rel_path: str) -> list[str]:
    text = safe_read_text(repo_root, rel_path)
    targets = sorted(
        {
            match.group(1)
            for match in MAKEFILE_TARGET_RE.finditer(text)
            if not match.group(1).startswith(".")
        }
    )
    return targets


def _extract_workflow_pins(repo_root: Path, workflow_dir_rel: str) -> dict[str, list[str]]:
    target_dir = resolve_under_root(repo_root, workflow_dir_rel)
    pins: dict[str, set[str]] = {}
    if not target_dir.is_dir():
        return {}
    for workflow_path in sorted(target_dir.glob("*.yml")):
        rel_path = str(workflow_path.relative_to(repo_root.resolve()))
        text = safe_read_text(repo_root, rel_path)
        for action_ref, commit_sha in WORKFLOW_ACTION_RE.findall(text):
            pins.setdefault(action_ref, set()).add(commit_sha)
    return {action_ref: sorted(shas) for action_ref, shas in sorted(pins.items())}


def collect_live_code_facts(repo_root: Path, live_config: dict[str, Any]) -> dict[str, Any]:
    """Collect all configured offline live_code facts deterministically."""
    facts: dict[str, Any] = {}
    if live_config.get("gradle_files"):
        facts["gradle"] = _extract_gradle_facts(repo_root, list(live_config["gradle_files"]))
    if live_config.get("package_json_files"):
        facts["npm"] = _extract_package_json_facts(
            repo_root, list(live_config["package_json_files"])
        )
    if live_config.get("pyproject_files"):
        facts["python"] = _extract_pyproject_facts(
            repo_root, list(live_config["pyproject_files"])
        )
    if live_config.get("archunit_files"):
        facts["archunit_rule_count"] = _extract_archunit_count(
            repo_root, list(live_config["archunit_files"])
        )
    if live_config.get("tech_stack_catalog"):
        facts["tech_stack"] = _extract_catalog_facts(
            repo_root, str(live_config["tech_stack_catalog"])
        )
    if live_config.get("makefile_path"):
        facts["makefile_targets"] = _extract_makefile_targets(
            repo_root, str(live_config["makefile_path"])
        )
    if live_config.get("workflow_dir"):
        facts["workflow_pins"] = _extract_workflow_pins(
            repo_root, str(live_config["workflow_dir"])
        )
    return facts
