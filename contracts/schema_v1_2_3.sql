-- ============================================================================
-- 프로젝트: 인퀴지션 (Inquisition) / 솔루션: 커밋사르 (Commissar)
-- 공통 PostgreSQL 15+ 스키마 정본 (v1.2.3)
-- 그룹: 콘클라베 (Conclave)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. 게이트 스캔 요청 및 GitHub Native Security 스냅샷
CREATE TABLE IF NOT EXISTS code_gate_requests (
    request_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    correlation_id UUID NOT NULL,
    schema_version VARCHAR(16) NOT NULL DEFAULT '1.2.3',
    request_type VARCHAR(16) NOT NULL CHECK (request_type IN ('INITIAL', 'RETRY', 'RECHECK')),
    trigger_event_type VARCHAR(24) NOT NULL,
    scm_provider VARCHAR(24) NOT NULL DEFAULT 'GITHUB',
    repository_id VARCHAR(128) NOT NULL,
    repository_full_name VARCHAR(255) NOT NULL,
    visibility VARCHAR(16) NOT NULL,
    head_sha VARCHAR(64) NOT NULL,
    base_sha VARCHAR(64),
    source_ref VARCHAR(255) NOT NULL,
    target_ref VARCHAR(255),
    pull_request_number INTEGER,
    changed_files JSONB NOT NULL DEFAULT '[]'::jsonb,
    recent_commits_summary JSONB NOT NULL DEFAULT '[]'::jsonb,
    initiator_user_id VARCHAR(128),
    initiator_username VARCHAR(128),
    actor_type VARCHAR(24) NOT NULL DEFAULT 'HUMAN',
    ci_provider VARCHAR(32) NOT NULL,
    pipeline_id VARCHAR(128) NOT NULL,
    ci_run_id VARCHAR(128) NOT NULL,
    runner_type VARCHAR(32) NOT NULL,
    gate_stage VARCHAR(32) NOT NULL,
    policy_profile_id VARCHAR(64) NOT NULL DEFAULT 'default-security-policy',
    policy_version VARCHAR(16) NOT NULL DEFAULT '1.2.3',
    github_native_security JSONB NOT NULL DEFAULT '{}'::jsonb,
    idempotency_key VARCHAR(255) NOT NULL UNIQUE,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cgr_repo_sha ON code_gate_requests(repository_full_name, head_sha);
CREATE INDEX IF NOT EXISTS idx_cgr_correlation ON code_gate_requests(correlation_id);

-- 2. 분석 실행 (AnalysisRun)
CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id UUID NOT NULL REFERENCES code_gate_requests(request_id) ON DELETE CASCADE,
    correlation_id UUID NOT NULL,
    run_status VARCHAR(16) NOT NULL CHECK (run_status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED', 'TIMEOUT')),
    detected_languages JSONB NOT NULL DEFAULT '[]'::jsonb,
    detected_frameworks JSONB NOT NULL DEFAULT '[]'::jsonb,
    analyzed_file_count INTEGER NOT NULL DEFAULT 0,
    total_finding_count INTEGER NOT NULL DEFAULT 0,
    error_code VARCHAR(64),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_runs_request_id ON analysis_runs(request_id);

-- 3. 개별 분석기 실행 상태 (AnalyzerExecution - 실행 완전성 검증용)
CREATE TABLE IF NOT EXISTS analyzer_executions (
    analyzer_execution_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    analyzer_name VARCHAR(64) NOT NULL,
    analyzer_version VARCHAR(32),
    analyzer_category VARCHAR(32) NOT NULL,
    required BOOLEAN NOT NULL DEFAULT TRUE,
    execution_status VARCHAR(16) NOT NULL CHECK (execution_status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'TIMEOUT', 'SKIPPED')),
    exit_code INTEGER,
    findings_count INTEGER NOT NULL DEFAULT 0,
    output_ref TEXT,
    error_code VARCHAR(64),
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_analyzer_exec_run ON analyzer_executions(run_id);

-- 4. 표준화된 취약점/위협 탐지 항목 (Finding)
CREATE TABLE IF NOT EXISTS findings (
    finding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    occurrence_id UUID NOT NULL DEFAULT gen_random_uuid(),
    repository_full_name VARCHAR(255) NOT NULL,
    fingerprint VARCHAR(128) NOT NULL,
    rule_id VARCHAR(128) NOT NULL,
    analyzer_name VARCHAR(64) NOT NULL,
    category VARCHAR(32) NOT NULL CHECK (category IN ('SAST', 'SECRET', 'DEPENDENCY', 'CONTAINER', 'IAC', 'MALWARE', 'MALICIOUS_LOGIC', 'TAMPERING', 'CONFIG')),
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN')),
    status VARCHAR(16) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'REOPENED', 'RESOLVED', 'SUPPRESSED')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    file_path TEXT,
    start_line INTEGER,
    end_line INTEGER,
    confidence NUMERIC(4, 3),
    identifiers JSONB NOT NULL DEFAULT '{}'::jsonb,
    target JSONB NOT NULL DEFAULT '{}'::jsonb,
    remediation TEXT,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(repository_full_name, fingerprint);

-- 5. 정제된 증적 (FindingEvidence - 마스킹 완료 데이터만 저장)
CREATE TABLE IF NOT EXISTS finding_evidences (
    evidence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id UUID NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE,
    occurrence_id UUID,
    evidence_type VARCHAR(32) NOT NULL,
    sanitized_content TEXT,
    content_ref TEXT,
    content_hash VARCHAR(128),
    redaction_status VARCHAR(24) NOT NULL CHECK (redaction_status IN ('NOT_REQUIRED', 'SANITIZED', 'REDACTION_FAILED', 'RESTRICTED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. 자격증명 유출 상세 메타데이터 (CredentialFindingDetail - 평문 비밀값 저장 금지)
CREATE TABLE IF NOT EXISTS credential_finding_details (
    finding_id UUID PRIMARY KEY REFERENCES findings(finding_id) ON DELETE CASCADE,
    credential_type VARCHAR(64) NOT NULL,
    credential_provider VARCHAR(64) NOT NULL,
    credential_scope VARCHAR(64) NOT NULL DEFAULT 'UNKNOWN',
    credential_fingerprint VARCHAR(128),
    fingerprint_key_id VARCHAR(64),
    detection_method VARCHAR(64) NOT NULL,
    validation_status VARCHAR(32) NOT NULL DEFAULT 'NOT_CHECKED',
    credential_state VARCHAR(32) NOT NULL DEFAULT 'NOT_CHECKED',
    response_status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    environment_type VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    credential_owner_ref VARCHAR(128),
    provider_resource_ref VARCHAR(255)
);

-- 7. GitHub 네이티브 보안 이벤트 수집 (교차 검증 입력)
CREATE TABLE IF NOT EXISTS github_security_events (
    security_event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    delivery_id VARCHAR(128) UNIQUE,
    repository_full_name VARCHAR(255) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    action VARCHAR(32) NOT NULL,
    alert_number INTEGER,
    state VARCHAR(32) NOT NULL,
    severity VARCHAR(16),
    rule_or_cve_id VARCHAR(128),
    file_path TEXT,
    raw_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_gh_sec_repo_state ON github_security_events(repository_full_name, state);

-- 8. AI 문맥 분석 결과 (AIAnalysisResult - BYOK / 자체 LLM 어댑터 메타 포함)
CREATE TABLE IF NOT EXISTS ai_analysis_results (
    ai_analysis_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    finding_id UUID REFERENCES findings(finding_id) ON DELETE SET NULL,
    model_provider VARCHAR(32) NOT NULL,
    model_name VARCHAR(64) NOT NULL,
    model_version VARCHAR(32),
    prompt_version VARCHAR(16) NOT NULL DEFAULT 'v1.2.3',
    execution_mode VARCHAR(24) NOT NULL DEFAULT 'LIVE',
    analysis_status VARCHAR(16) NOT NULL,
    verdict VARCHAR(24) NOT NULL CHECK (verdict IN ('CONFIRMED', 'LIKELY', 'UNCERTAIN', 'FALSE_POSITIVE', 'NOT_ASSESSED')),
    exploitability VARCHAR(16),
    impact VARCHAR(16),
    rationale TEXT NOT NULL,
    recommended_action TEXT,
    confidence NUMERIC(4, 3),
    input_redaction_status VARCHAR(24) NOT NULL CHECK (input_redaction_status <> 'REDACTION_FAILED'),
    analyzed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. 종합 위험도 평가 (RiskAssessment)
CREATE TABLE IF NOT EXISTS risk_assessments (
    assessment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    finding_id UUID REFERENCES findings(finding_id) ON DELETE CASCADE,
    assessment_scope VARCHAR(16) NOT NULL CHECK (assessment_scope IN ('FINDING', 'RUN')),
    risk_score NUMERIC(5, 2) NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_level VARCHAR(16) NOT NULL,
    cross_validation JSONB,
    risk_factors JSONB NOT NULL DEFAULT '{}'::jsonb,
    scoring_method_version VARCHAR(16) NOT NULL DEFAULT 'v1.2.3',
    assessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. 최종 정책 판정 (PolicyDecision - 우선순위: BLOCK > ERROR > REVIEW > PASS)
-- [불변성 원칙] policy_decisions는 INSERT만 허용하며 UPDATE 금지.
--   - REVIEW 등 예외 승인은 exception_requests에 기록
--   - 실제 통과/우회 집행은 enforcement_results(override_applied = TRUE)에 기록
--   - 코드 수정 후 재검사는 새 code_gate_requests -> 새 run_id -> 새 policy_decisions로 적재
CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL UNIQUE REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    decision VARCHAR(16) NOT NULL CHECK (decision IN ('PASS', 'BLOCK', 'REVIEW', 'ERROR')),
    policy_version VARCHAR(16) NOT NULL DEFAULT '1.2.3',
    decision_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    blocking_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    required_check_status VARCHAR(16) NOT NULL CHECK (required_check_status IN ('SUCCESS', 'FAILURE', 'NEUTRAL', 'PENDING')),
    error_code VARCHAR(64),
    decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. 예외 승인 및 Tailscale MFA 점검 모드 (ExceptionRequest)
CREATE TABLE IF NOT EXISTS exception_requests (
    exception_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID REFERENCES analysis_runs(run_id) ON DELETE SET NULL,
    decision_id UUID REFERENCES policy_decisions(decision_id) ON DELETE SET NULL,
    exception_type VARCHAR(24) NOT NULL CHECK (exception_type IN ('NORMAL_EXCEPTION', 'BREAK_GLASS', 'MAINTENANCE_WINDOW')),
    requester_id VARCHAR(128) NOT NULL,
    approver_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    tailscale_node_tag VARCHAR(64),
    mfa_verified BOOLEAN NOT NULL DEFAULT FALSE,
    approval_count INTEGER NOT NULL DEFAULT 1,
    repository_full_name VARCHAR(255) NOT NULL,
    branch_name VARCHAR(128) NOT NULL,
    commit_sha VARCHAR(64),
    bypassed_checks JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason TEXT NOT NULL,
    exception_status VARCHAR(24) NOT NULL CHECK (exception_status IN ('REQUESTED', 'APPROVED', 'REJECTED', 'USED', 'EXPIRED', 'REVOKED', 'POST_REVIEW_REQUIRED', 'CLOSED')),
    recheck_run_id UUID REFERENCES analysis_runs(run_id) ON DELETE SET NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approved_at TIMESTAMPTZ,
    used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL
);

-- 12. 집행 결과 및 체크포인트 자동 복구 (EnforcementResult)
CREATE TABLE IF NOT EXISTS enforcement_results (
    enforcement_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    decision_id UUID REFERENCES policy_decisions(decision_id) ON DELETE SET NULL,
    request_id UUID NOT NULL REFERENCES code_gate_requests(request_id) ON DELETE CASCADE,
    repository_full_name VARCHAR(255) NOT NULL,
    ci_provider VARCHAR(32) NOT NULL,
    target_commit VARCHAR(64) NOT NULL,
    artifact_digest VARCHAR(128),
    image_tag VARCHAR(128),
    gate_stage VARCHAR(32) NOT NULL,
    actual_status VARCHAR(24) NOT NULL CHECK (actual_status IN ('ALLOWED', 'BLOCKED', 'HELD', 'ERROR_BLOCKED', 'MAINTENANCE_BYPASS', 'ROLLED_BACK', 'UNKNOWN')),
    merge_blocked BOOLEAN NOT NULL,
    deploy_blocked BOOLEAN NOT NULL,
    override_applied BOOLEAN NOT NULL DEFAULT FALSE,
    exception_id UUID REFERENCES exception_requests(exception_id) ON DELETE SET NULL,
    is_verified_checkpoint BOOLEAN NOT NULL DEFAULT FALSE,
    rollback_triggered BOOLEAN NOT NULL DEFAULT FALSE,
    restored_checkpoint_sha VARCHAR(64),
    revert_pr_url TEXT,
    failure_reason TEXT,
    enforced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_enf_verified_cp ON enforcement_results(repository_full_name, is_verified_checkpoint, enforced_at DESC);

-- 13. 개발자/벤더 위반 이력 및 위험 프로필 (2트랙 경보용)
CREATE TABLE IF NOT EXISTS developer_violation_events (
    violation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_full_name VARCHAR(255) NOT NULL,
    actor_id VARCHAR(128) NOT NULL,
    actor_username VARCHAR(128),
    run_id UUID NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    finding_id UUID REFERENCES findings(finding_id) ON DELETE SET NULL,
    violation_category VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS developer_risk_profiles (
    profile_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_full_name VARCHAR(255) NOT NULL,
    actor_id VARCHAR(128) NOT NULL,
    actor_username VARCHAR(128),
    violation_count_30d INTEGER NOT NULL DEFAULT 0,
    critical_count_30d INTEGER NOT NULL DEFAULT 0,
    risk_tier VARCHAR(16) NOT NULL DEFAULT 'NORMAL' CHECK (risk_tier IN ('NORMAL', 'WATCHLIST', 'HIGH_RISK')),
    last_violation_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (repository_full_name, actor_id)
);

-- 14. 불변 감사 원장 (AuditEvent)
CREATE TABLE IF NOT EXISTS audit_events (
    audit_event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    correlation_id UUID,
    event_source VARCHAR(64) NOT NULL,
    event_category VARCHAR(32) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    repository_full_name VARCHAR(255),
    run_id UUID,
    finding_id UUID,
    actor_id VARCHAR(128),
    message TEXT NOT NULL,
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 15. Transactional Outbox 이벤트 전달 추적 (Wazuh / Shuffle / Discord)
CREATE TABLE IF NOT EXISTS integration_deliveries (
    delivery_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_event_type VARCHAR(64) NOT NULL,
    source_event_id UUID NOT NULL,
    target_system VARCHAR(24) NOT NULL CHECK (target_system IN ('WAZUH', 'SHUFFLE', 'DISCORD')),
    target_workflow VARCHAR(64),
    dedupe_key VARCHAR(255),
    repeat_count INTEGER NOT NULL DEFAULT 1,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivery_status VARCHAR(24) NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING', 'SENT', 'SUCCESS', 'RETRYING', 'FAILED', 'DEAD_LETTER')),
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    error_code VARCHAR(64),
    payload_redaction_status VARCHAR(24) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_status ON integration_deliveries(delivery_status, last_attempt_at);
