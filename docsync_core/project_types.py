# ---
# title: docsync_core-project-types
# description: 프로젝트 유형(T1~T7)별 필수 문서 역할·README 5단 요약 라벨·표준 문서 초안 카탈로그 단일 정본
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 모든 저장소에 동일한 문서 목록을 강제하면 DB나 웹 서버가 없는 도구 저장소에 빈 문서가 생기고,
#   반대로 기준이 없으면 필수 아키텍처·보안·참고자료 문서가 누락된다. 유형별 단일 정본 표로 고정해야 한다.
# [동작] 8개 프로젝트 유형(T1~T6, T7a meta_ops, T7b profile_hub)의 필수·선택 문서 역할, README 5단 요약
#   라벨, 기본 경로 제안을 불변 데이터 모델로 제공한다.
# [확인] tests/test_doc_matrix_and_format.py에서 유형 조회·필수 역할 누락·스캐폴딩 출력을 검증한다.
# [한계] 신규 프로젝트 유형이나 문서 역할 추가 시 본 정본과 schemas/docsync-manifest.v2.schema.json을 함께 갱신한다.

"""Canonical project-type taxonomy, required document roles, and README summary specs."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DocRoleSpec:
    """Metadata and scaffold defaults for a canonical document role."""

    role_id: str
    title_ko: str
    group: str
    default_path: str


@dataclass(frozen=True)
class ProjectTypeSpec:
    """Deterministic documentation and README format requirements per project type."""

    type_id: str
    tier_code: str
    title_ko: str
    entrypoint_label: str
    design_label: str
    evidence_label: str
    required_docs: tuple[str, ...]
    optional_docs: tuple[str, ...]
    required_h2_sections: tuple[str, ...]
    require_five_part_summary: bool = True

    @property
    def summary_labels(self) -> tuple[str, ...]:
        """Return ordered 5-part README summary labels for this project type."""
        return (
            "소개",
            "실측 · 특징",
            self.entrypoint_label,
            self.design_label,
            self.evidence_label,
        )


STANDARD_H2_SECTIONS: tuple[str, ...] = (
    "1. 핵심 구조",
    "2. 저장소 구조",
    "3. 빠른 시작",
    "4. 문서 지도",
    "5. 적용 경계 및 라이선스",
)


DOC_ROLES: dict[str, DocRoleSpec] = {
    "architecture": DocRoleSpec("architecture", "아키텍처", "design", "docs/architecture.md"),
    "database": DocRoleSpec("database", "데이터베이스 설계", "design", "docs/database-design.md"),
    "api": DocRoleSpec("api", "API 설계", "design", "docs/api-design.md"),
    "cli_contract": DocRoleSpec("cli_contract", "CLI 계약 · 스키마", "design", "docs/cli-contract.md"),
    "deployment": DocRoleSpec("deployment", "배포 · 릴리스 전략", "design", "docs/deployment-strategy.md"),
    "cicd": DocRoleSpec("cicd", "CI/CD · 검증 가이드", "design", "docs/cicd-guide.md"),
    "runbook": DocRoleSpec("runbook", "장애 런북", "design", "docs/incident-runbook.md"),
    "security": DocRoleSpec("security", "보안 · 권한 경계", "design", "docs/security-boundary.md"),
    "compatibility": DocRoleSpec("compatibility", "지원 환경 · 한계", "design", "docs/compatibility.md"),
    "scenarios": DocRoleSpec("scenarios", "시나리오 · 변수 통제", "design", "docs/scenarios/README.md"),
    "taxonomy": DocRoleSpec("taxonomy", "체계 분류 · 읽기 순서", "design", "docs/taxonomy.md"),
    "mirror_spec": DocRoleSpec("mirror_spec", "트랙 · 미러링 규격", "design", "docs/track-spec.md"),
    "tech_stack": DocRoleSpec("tech_stack", "기술 스택 추적", "design", "docs/tech-stack/README.md"),
    "docs_index": DocRoleSpec("docs_index", "전체 문서", "design", "docs/README.md"),
    "verification": DocRoleSpec("verification", "실측 리포트", "evidence", "docs/docsync/VERIFICATION.md"),
    "verification_hub": DocRoleSpec("verification_hub", "통합 검증 허브", "evidence", "docs/docsync/HUB.md"),
    "ops_report": DocRoleSpec("ops_report", "운영 리포트", "evidence", "docs/ops-reports/OPS_REPORT.md"),
    "weekly_review": DocRoleSpec("weekly_review", "주간 리뷰", "evidence", "docs/reviews/LATEST.md"),
    "audit_ledger": DocRoleSpec("audit_ledger", "출처 · 감사 원장", "evidence", "docs/audit-ledger.md"),
    "references": DocRoleSpec("references", "참고 자료", "evidence", "references/README.md"),
    "cost_guardrail": DocRoleSpec("cost_guardrail", "비용 가드레일", "evidence", "docs/cost-guardrail.md"),
    "benchmark": DocRoleSpec("benchmark", "성능 · SLA 벤치마크", "evidence", "docs/benchmark.md"),
    "hook_policy": DocRoleSpec("hook_policy", "훅 · 상태 전이 정책", "design", "docs/hook-policy.md"),
}


PROJECT_TYPES: dict[str, ProjectTypeSpec] = {
    "web_service": ProjectTypeSpec(
        type_id="web_service",
        tier_code="T1",
        title_ko="클라우드 실운영 웹·API 서비스",
        entrypoint_label="웹 · API",
        design_label="설계 · 운영 문서",
        evidence_label="주간 실측 · 근거",
        required_docs=(
            "architecture",
            "database",
            "api",
            "deployment",
            "cicd",
            "runbook",
            "security",
            "tech_stack",
            "docs_index",
            "verification",
            "ops_report",
            "weekly_review",
            "references",
        ),
        optional_docs=("cost_guardrail", "benchmark"),
        required_h2_sections=STANDARD_H2_SECTIONS,
    ),
    "system_tool": ProjectTypeSpec(
        type_id="system_tool",
        tier_code="T2",
        title_ko="커널·시스템·보안 네이티브 도구",
        entrypoint_label="설치 · 쇼케이스",
        design_label="설계 · 운영 문서",
        evidence_label="실측 · 근거",
        required_docs=(
            "architecture",
            "deployment",
            "cicd",
            "security",
            "compatibility",
            "docs_index",
            "verification",
            "references",
        ),
        optional_docs=("benchmark", "runbook", "tech_stack"),
        required_h2_sections=STANDARD_H2_SECTIONS,
    ),
    "cli_engine": ProjectTypeSpec(
        type_id="cli_engine",
        tier_code="T3",
        title_ko="명령줄 도구 · 에이전트 제어 엔진",
        entrypoint_label="설치 · CLI",
        design_label="설계 · 운영 문서",
        evidence_label="실측 · 근거",
        required_docs=(
            "architecture",
            "cli_contract",
            "cicd",
            "security",
            "docs_index",
            "verification",
            "references",
        ),
        optional_docs=("database", "deployment", "hook_policy", "tech_stack"),
        required_h2_sections=STANDARD_H2_SECTIONS,
    ),
    "verification_lab": ProjectTypeSpec(
        type_id="verification_lab",
        tier_code="T4",
        title_ko="독립 검증 랩 · 쇼케이스 프로토타입",
        entrypoint_label="쇼케이스 · 실행",
        design_label="설계 · 시나리오 문서",
        evidence_label="실측 · 근거",
        required_docs=(
            "architecture",
            "scenarios",
            "cicd",
            "docs_index",
            "verification",
            "references",
        ),
        optional_docs=("database", "deployment", "ops_report", "cost_guardrail"),
        required_h2_sections=STANDARD_H2_SECTIONS,
    ),
    "research_archive": ProjectTypeSpec(
        type_id="research_archive",
        tier_code="T5",
        title_ko="연구 · 공학 표준 · 필독 문헌 아카이브",
        entrypoint_label="핵심 정본 · 읽기 순서",
        design_label="체계 · 문서 지도",
        evidence_label="감사 · 출처",
        required_docs=(
            "taxonomy",
            "audit_ledger",
            "docs_index",
            "references",
        ),
        optional_docs=("architecture", "verification"),
        required_h2_sections=STANDARD_H2_SECTIONS,
    ),
    "learning_track": ProjectTypeSpec(
        type_id="learning_track",
        tier_code="T6",
        title_ko="학습 · 수련 트랙 및 카타 저장소",
        entrypoint_label="트랙 · 실습 실행",
        design_label="규격 · 문서 지도",
        evidence_label="검증 · 출처",
        required_docs=(
            "mirror_spec",
            "docs_index",
            "references",
        ),
        optional_docs=("architecture", "cicd", "verification"),
        required_h2_sections=STANDARD_H2_SECTIONS,
    ),
    "meta_ops": ProjectTypeSpec(
        type_id="meta_ops",
        tier_code="T7",
        title_ko="패키지 배포 · 운영 · 심볼릭 링크 저장소",
        entrypoint_label="색인 · 설치",
        design_label="운영 · 보안 경계",
        evidence_label="검증 · 근거",
        required_docs=(
            "security",
            "docs_index",
        ),
        optional_docs=("deployment", "cicd", "verification", "references"),
        required_h2_sections=STANDARD_H2_SECTIONS,
    ),
    "profile_hub": ProjectTypeSpec(
        type_id="profile_hub",
        tier_code="T7-HUB",
        title_ko="다중 저장소 프로필 대문 · 통합 검증 허브",
        entrypoint_label="프로필 · 통합 허브",
        design_label="실험 · 상세 문서",
        evidence_label="통합 실측 허브",
        required_docs=(
            "verification_hub",
            "docs_index",
        ),
        optional_docs=("architecture", "references"),
        required_h2_sections=(),
        require_five_part_summary=False,
    ),
}

VALID_PROJECT_TYPES = frozenset(PROJECT_TYPES.keys())
VALID_DOC_ROLES = frozenset(DOC_ROLES.keys())


def get_project_type_spec(project_type: str) -> ProjectTypeSpec:
    """Return canonical ProjectTypeSpec or raise ValueError for unknown types."""
    spec = PROJECT_TYPES.get(project_type)
    if spec is None:
        raise ValueError(f"Unsupported project_type: {project_type}")
    return spec
