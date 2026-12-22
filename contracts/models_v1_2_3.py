# models_v1_2_3.py — v1.2.2 대비: CIProvider에 GITEA_ACTIONS/GITEA_HOOK 추가, 기본 버전 문자열 1.2.3 (스키마 v1.2.3과 일치)
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator


# ============================================================================
# 1. 공통 Enum 정의 (v1.2.3 정본)
# ============================================================================

class RequestType(str, Enum):
    INITIAL = "INITIAL"
    RETRY = "RETRY"
    RECHECK = "RECHECK"


class TriggerEventType(str, Enum):
    PUSH = "PUSH"
    PULL_REQUEST = "PULL_REQUEST"
    MANUAL = "MANUAL"
    SCHEDULED = "SCHEDULED"


class Visibility(str, Enum):
    PUBLIC = "PUBLIC"
    PRIVATE = "PRIVATE"
    INTERNAL = "INTERNAL"


class ActorType(str, Enum):
    HUMAN = "HUMAN"
    BOT = "BOT"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"
    UNKNOWN = "UNKNOWN"


class CIProvider(str, Enum):
    GITHUB_ACTIONS = "GITHUB_ACTIONS"
    JENKINS = "JENKINS"
    GITEA_ACTIONS = "GITEA_ACTIONS"  # v1.2.3: Gitea 러너(Actions) 경로
    GITEA_HOOK = "GITEA_HOOK"        # v1.2.3: Gitea pre-receive 푸시 차단 경로


class RunnerType(str, Enum):
    SELF_HOSTED = "SELF_HOSTED"
    GITHUB_HOSTED = "GITHUB_HOSTED"
    JENKINS_AGENT = "JENKINS_AGENT"


class GateStage(str, Enum):
    PRE_MERGE = "PRE_MERGE"
    PRE_DEPLOY = "PRE_DEPLOY"
    ON_PUSH_AUDIT = "ON_PUSH_AUDIT"
    MANUAL_SCAN = "MANUAL_SCAN"


class AnalysisMode(str, Enum):
    DIFF_ONLY = "DIFF_ONLY"
    DIFF_WITH_CONTEXT = "DIFF_WITH_CONTEXT"
    FULL_REPOSITORY = "FULL_REPOSITORY"


class NativeFallbackPolicy(str, Enum):
    IGNORE_AND_CONTINUE = "IGNORE_AND_CONTINUE"
    WARN_ON_UNAVAILABLE = "WARN_ON_UNAVAILABLE"
    FAIL_CLOSED = "FAIL_CLOSED"


class RunStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    TIMEOUT = "TIMEOUT"


class ExecutionStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    SKIPPED = "SKIPPED"


class FindingCategory(str, Enum):
    SAST = "SAST"
    SECRET = "SECRET"
    DEPENDENCY = "DEPENDENCY"
    CONTAINER = "CONTAINER"
    IAC = "IAC"
    MALWARE = "MALWARE"
    MALICIOUS_LOGIC = "MALICIOUS_LOGIC"  # AI 단독 악성 로직(Logic Bomb 등) 탐지
    TAMPERING = "TAMPERING"              # 게이트 설정·워크플로우 무단 변조 시도
    CONFIG = "CONFIG"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    REOPENED = "REOPENED"
    RESOLVED = "RESOLVED"
    SUPPRESSED = "SUPPRESSED"


class RedactionStatus(str, Enum):
    NOT_REQUIRED = "NOT_REQUIRED"
    SANITIZED = "SANITIZED"
    REDACTION_FAILED = "REDACTION_FAILED"
    RESTRICTED = "RESTRICTED"


class AIVerdict(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    UNCERTAIN = "UNCERTAIN"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NOT_ASSESSED = "NOT_ASSESSED"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    UNKNOWN = "UNKNOWN"


class Decision(str, Enum):
    PASS = "PASS"
    BLOCK = "BLOCK"
    REVIEW = "REVIEW"
    ERROR = "ERROR"


class RequiredCheckStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    NEUTRAL = "NEUTRAL"
    PENDING = "PENDING"


class ExceptionType(str, Enum):
    NORMAL_EXCEPTION = "NORMAL_EXCEPTION"
    BREAK_GLASS = "BREAK_GLASS"
    MAINTENANCE_WINDOW = "MAINTENANCE_WINDOW"


class ExceptionStatus(str, Enum):
    REQUESTED = "REQUESTED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    USED = "USED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    POST_REVIEW_REQUIRED = "POST_REVIEW_REQUIRED"
    CLOSED = "CLOSED"


class EnforcementActualStatus(str, Enum):
    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    HELD = "HELD"
    ERROR_BLOCKED = "ERROR_BLOCKED"
    MAINTENANCE_BYPASS = "MAINTENANCE_BYPASS"
    ROLLED_BACK = "ROLLED_BACK"
    UNKNOWN = "UNKNOWN"


class TargetSystem(str, Enum):
    WAZUH = "WAZUH"
    SHUFFLE = "SHUFFLE"
    DISCORD = "DISCORD"


class DeliveryStatus(str, Enum):
    PENDING = "PENDING"
    SENT = "SENT"
    SUCCESS = "SUCCESS"
    RETRYING = "RETRYING"
    FAILED = "FAILED"
    DEAD_LETTER = "DEAD_LETTER"


# ============================================================================
# 2. CodeGateRequest & GitHub 네이티브 설정 (P3 -> P1/P2)
# ============================================================================

FORBIDDEN_SECRET_PATTERNS = (
    "ghp_",
    "gho_",
    "github_pat_",
    "AKIA",
    "-----BEGIN PRIVATE KEY-----",
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://:",
)

FORBIDDEN_ENV_FILE_PATTERNS = (
    ".env",
    ".env.local",
    ".env.dev",
    ".env.development",
    ".env.staging",
    ".env.prod",
    ".env.production",
    "credentials.json",
)

ALLOWED_ENV_TEMPLATE_FILES = (
    ".env.example",
    ".env.template",
    ".env.sample",
)


class TriggerInfo(BaseModel):
    event_type: TriggerEventType
    event_action: Optional[str] = None
    source_event_id: Optional[str] = None


class RepositoryContext(BaseModel):
    scm_provider: str = "GITHUB"
    repository_id: str
    owner: str
    name: str
    visibility: Visibility
    default_branch: Optional[str] = "main"

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


def is_forbidden_secret_file(file_path: str) -> bool:
    """실수나 AI 에이전트 작업 중 .env 및 자격증명 파일이 커밋되는 것을 입구에서 차단"""
    normalized = file_path.strip().replace("\\", "/")
    basename = normalized.split("/")[-1].lower()
    if basename in ALLOWED_ENV_TEMPLATE_FILES:
        return False
    if basename in FORBIDDEN_ENV_FILE_PATTERNS or basename.startswith(".env."):
        return True
    if basename.endswith((".pem", ".key", ".p12", ".pfx")) or basename in ("id_rsa", "id_ed25519"):
        return True
    return False


class RevisionInfo(BaseModel):
    head_sha: str = Field(..., min_length=7, max_length=64)
    base_sha: Optional[str] = Field(default=None, max_length=64)
    source_ref: str
    target_ref: Optional[str] = None
    pull_request_number: Optional[int] = None
    changed_files: List[str] = Field(default_factory=list)
    recent_commits_summary: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="직전 N개 커밋 요약(sha, author, message, files) - 문맥 분석용",
    )


class InitiatorInfo(BaseModel):
    platform_user_id: Optional[str] = None
    username: Optional[str] = None
    actor_type: ActorType = ActorType.HUMAN


class ExecutionInfo(BaseModel):
    ci_provider: CIProvider
    pipeline_id: str
    ci_run_id: str  # 외부 CI 실행 번호 (내부 run_id와 명확히 분리)
    run_number: Optional[int] = None
    attempt: int = 1
    runner_type: RunnerType
    runner_id: Optional[str] = None
    timeout_seconds: int = 90


class GateConfig(BaseModel):
    gate_stage: GateStage
    policy_profile_id: str = "default-security-policy"
    policy_version: str = "1.2.3"
    analysis_profile_id: Optional[str] = "multi-language-default"


class AnalysisScope(BaseModel):
    analysis_mode: AnalysisMode = AnalysisMode.DIFF_WITH_CONTEXT
    include_related_files: bool = True
    include_dependency_analysis: bool = True
    include_git_history_scan: bool = True
    history_depth: int = 10


class GitHubNativeSecurityConfig(BaseModel):
    """레포지토리별 GitHub 자체 보안 기능 활성화 상태 명시 (교차 검증 오작동 방지)"""
    enabled: bool = True
    push_protection_enabled: bool = False  # 단일 더미 Repository B 테스트 시 False 고정
    secret_scanning_enabled: bool = True
    dependabot_alerts_enabled: bool = True
    code_scanning_enabled: bool = True
    fallback_policy: NativeFallbackPolicy = NativeFallbackPolicy.IGNORE_AND_CONTINUE


class AuthReference(BaseModel):
    auth_provider: str = "GITHUB"
    auth_method: str
    credential_ref: Optional[str] = None
    permission_profile_id: str = "github-readonly"

    @model_validator(mode="after")
    def reject_raw_secrets(self) -> "AuthReference":
        if self.credential_ref:
            for prefix in FORBIDDEN_SECRET_PATTERNS:
                if prefix in self.credential_ref:
                    raise ValueError("credential_ref에 평문 토큰/비밀키를 포함할 수 없습니다.")
        return self


class TrackingInfo(BaseModel):
    event_delivery_id: Optional[str] = None
    idempotency_key: str


class CodeGateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.2.3"
    request_id: UUID = Field(default_factory=uuid4)
    correlation_id: UUID = Field(default_factory=uuid4)
    request_type: RequestType = RequestType.INITIAL

    trigger: TriggerInfo
    repository: RepositoryContext
    revision: RevisionInfo
    initiator: InitiatorInfo
    execution: ExecutionInfo
    gate: GateConfig
    analysis_scope: AnalysisScope = Field(default_factory=AnalysisScope)
    github_native_security: GitHubNativeSecurityConfig = Field(default_factory=GitHubNativeSecurityConfig)
    authentication: AuthReference
    requested_at: datetime
    tracking: TrackingInfo


# ============================================================================
# 3. P1 분석 및 Finding / Credential 모델
# ============================================================================

class AnalysisRun(BaseModel):
    run_id: UUID = Field(default_factory=uuid4)
    request_id: UUID
    correlation_id: UUID
    run_status: RunStatus = RunStatus.QUEUED
    detected_languages: List[str] = Field(default_factory=list)
    detected_frameworks: List[str] = Field(default_factory=list)
    analyzed_file_count: int = 0
    total_finding_count: int = 0
    error_code: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None


class AnalyzerExecution(BaseModel):
    analyzer_execution_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    analyzer_name: str
    analyzer_version: Optional[str] = None
    analyzer_category: str
    required: bool = True
    execution_status: ExecutionStatus = ExecutionStatus.QUEUED
    exit_code: Optional[int] = None
    findings_count: int = 0
    output_ref: Optional[str] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None


class FindingEvidence(BaseModel):
    evidence_id: UUID = Field(default_factory=uuid4)
    finding_id: UUID
    occurrence_id: Optional[UUID] = None
    evidence_type: str
    sanitized_content: Optional[str] = None
    content_ref: Optional[str] = None
    content_hash: Optional[str] = None
    redaction_status: RedactionStatus
    created_at: datetime


class CredentialFindingDetail(BaseModel):
    finding_id: UUID
    credential_type: str
    credential_provider: str
    credential_scope: str = "UNKNOWN"
    credential_fingerprint: Optional[str] = None
    fingerprint_key_id: Optional[str] = None
    detection_method: str
    validation_status: str = "NOT_CHECKED"
    credential_state: str = "NOT_CHECKED"
    response_status: str = "OPEN"
    environment_type: str = "UNKNOWN"
    credential_owner_ref: Optional[str] = None
    provider_resource_ref: Optional[str] = None


class FindingBundle(BaseModel):
    """P1 -> P2 인계 및 API 교환용 조립 뷰 (저장 시 3개 테이블로 분리)"""
    finding_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    occurrence_id: UUID = Field(default_factory=uuid4)
    repository_full_name: str
    fingerprint: str
    rule_id: str
    analyzer_name: str
    category: FindingCategory
    severity: Severity
    status: FindingStatus = FindingStatus.OPEN
    title: str
    description: str
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    confidence: Optional[float] = None
    identifiers: Dict[str, List[str]] = Field(default_factory=dict)
    target: Dict[str, Any] = Field(default_factory=dict)
    remediation: Optional[str] = None
    evidences: List[FindingEvidence] = Field(default_factory=list)
    credential_detail: Optional[CredentialFindingDetail] = None
    observed_at: datetime


# ============================================================================
# 4. P2 AI 분석, 교차 검증 위험도 평가, 정책 판정 모델
# ============================================================================

class CrossValidationSummary(BaseModel):
    """RiskAssessment.risk_factors 내부에 기록되는 GitHub 네이티브 교차 검증 표준 구조"""
    native_secret_matched: bool = False
    native_dependabot_matched: bool = False
    native_codeql_matched: bool = False
    matched_security_event_ids: List[UUID] = Field(default_factory=list)
    cross_validation_bonus_score: float = 0.0
    reachability_verified: Optional[bool] = None


class AIAnalysisResult(BaseModel):
    ai_analysis_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    finding_id: Optional[UUID] = None
    model_provider: str
    model_name: str
    model_version: Optional[str] = None
    prompt_version: str = "v1.2.3"
    execution_mode: str = "LIVE"
    analysis_status: ExecutionStatus
    verdict: AIVerdict
    exploitability: Optional[RiskLevel] = None
    impact: Optional[RiskLevel] = None
    rationale: str
    recommended_action: Optional[str] = None
    confidence: Optional[float] = None
    input_redaction_status: RedactionStatus
    analyzed_at: datetime

    @model_validator(mode="after")
    def verify_redaction_gate(self) -> "AIAnalysisResult":
        if self.input_redaction_status == RedactionStatus.REDACTION_FAILED:
            raise ValueError("정제 실패(REDACTION_FAILED) 데이터는 AI 분석 결과로 승인될 수 없습니다.")
        return self


class RiskAssessment(BaseModel):
    assessment_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    finding_id: Optional[UUID] = None
    assessment_scope: str  # FINDING | RUN
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_level: Severity
    cross_validation: Optional[CrossValidationSummary] = None
    risk_factors: Dict[str, Any] = Field(default_factory=dict)
    scoring_method_version: str = "v1.2.3"
    assessed_at: datetime


class PolicyDecision(BaseModel):
    decision_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    decision: Decision
    policy_version: str = "1.2.3"
    decision_reasons: List[str] = Field(default_factory=list)
    blocking_finding_ids: List[UUID] = Field(default_factory=list)
    required_check_status: RequiredCheckStatus
    error_code: Optional[str] = None
    decided_at: datetime


# ============================================================================
# 5. P3 통제·체크포인트 복구(EnforcementResult) & 예외/점검(ExceptionRequest)
# ============================================================================

class ExceptionRequest(BaseModel):
    exception_id: UUID = Field(default_factory=uuid4)
    run_id: Optional[UUID] = None
    decision_id: Optional[UUID] = None
    exception_type: ExceptionType = ExceptionType.BREAK_GLASS
    requester_id: str
    approver_ids: List[str] = Field(default_factory=list)
    tailscale_node_tag: Optional[str] = None
    mfa_verified: bool = False
    approval_count: int = 1
    repository_full_name: str
    branch_name: str
    commit_sha: Optional[str] = None
    bypassed_checks: List[str] = Field(default_factory=list)
    reason: str
    exception_status: ExceptionStatus = ExceptionStatus.REQUESTED
    recheck_run_id: Optional[UUID] = None
    requested_at: datetime
    approved_at: Optional[datetime] = None
    used_at: Optional[datetime] = None
    expires_at: datetime


class EnforcementResult(BaseModel):
    enforcement_id: UUID = Field(default_factory=uuid4)
    decision_id: Optional[UUID] = None  # 게이트 자체 다운 시 None 허용
    request_id: UUID
    repository_full_name: str
    ci_provider: CIProvider
    target_commit: str
    artifact_digest: Optional[str] = None
    image_tag: Optional[str] = None
    gate_stage: GateStage
    actual_status: EnforcementActualStatus
    merge_blocked: bool
    deploy_blocked: bool
    override_applied: bool = False
    exception_id: Optional[UUID] = None

    # 자동 체크포인트 복구(Verified Checkpoint Rollback) 필드
    is_verified_checkpoint: bool = False
    rollback_triggered: bool = False
    restored_checkpoint_sha: Optional[str] = None
    revert_pr_url: Optional[str] = None

    failure_reason: Optional[str] = None
    enforced_at: datetime


# ============================================================================
# 6. P4 감사, Wazuh 투영(1단계 평면), Shuffle/Discord 전달 모델
# ============================================================================

class WazuhEventEnvelope(BaseModel):
    """Wazuh JSON Decoder 호환을 위해 attributes는 1단계 평면 key-value만 허용"""
    event_id: UUID = Field(default_factory=uuid4)
    schema_version: str = "1.2.3"
    event_source: str
    event_category: str
    event_type: str
    severity: Severity
    occurred_at: datetime
    observed_at: datetime
    correlation_id: Optional[UUID] = None
    repository_full_name: Optional[str] = None
    run_id: Optional[UUID] = None
    finding_id: Optional[UUID] = None
    actor_id: Optional[str] = None
    message: str
    attributes: Dict[str, str | int | float | bool | None] = Field(default_factory=dict)
    data_classification: str = "INTERNAL"


class IntegrationDelivery(BaseModel):
    delivery_id: UUID = Field(default_factory=uuid4)
    source_event_type: str
    source_event_id: UUID
    target_system: TargetSystem
    target_workflow: Optional[str] = None  # WF-GLOBAL-ALERT | WF-TARGETED-WARN
    dedupe_key: Optional[str] = None
    repeat_count: int = 1
    first_seen_at: datetime
    last_seen_at: datetime
    delivery_status: DeliveryStatus = DeliveryStatus.PENDING
    attempt_count: int = 0
    last_attempt_at: Optional[datetime] = None
    delivered_at: Optional[datetime] = None
    error_code: Optional[str] = None
    payload_redaction_status: RedactionStatus
