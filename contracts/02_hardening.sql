-- ============================================================================
-- 커밋사르(Commissar) DB 하드닝 v1.2.3 — 판정·감사·집행 원장 불변화 + 앱 권한 분리
-- 01_schema.sql(schema_v1_2_3.sql) 다음에 실행된다. 여러 번 실행해도 안전하다.
-- ============================================================================

-- 1) 불변 원장: UPDATE / DELETE 시도 자체를 DB가 거부
CREATE OR REPLACE FUNCTION forbid_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '[COMMISSAR] % 는 불변 원장입니다 (% 금지)', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_pd_immutable ON policy_decisions;
CREATE TRIGGER trg_pd_immutable BEFORE UPDATE OR DELETE ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

DROP TRIGGER IF EXISTS trg_audit_immutable ON audit_events;
CREATE TRIGGER trg_audit_immutable BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

DROP TRIGGER IF EXISTS trg_enf_immutable ON enforcement_results;
CREATE TRIGGER trg_enf_immutable BEFORE UPDATE OR DELETE ON enforcement_results
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- TRUNCATE(테이블 통째 비우기)는 행 트리거를 거치지 않으므로 문장 트리거로 따로 막는다
DROP TRIGGER IF EXISTS trg_pd_no_truncate ON policy_decisions;
CREATE TRIGGER trg_pd_no_truncate BEFORE TRUNCATE ON policy_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();
DROP TRIGGER IF EXISTS trg_audit_no_truncate ON audit_events;
CREATE TRIGGER trg_audit_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();
DROP TRIGGER IF EXISTS trg_enf_no_truncate ON enforcement_results;
CREATE TRIGGER trg_enf_no_truncate BEFORE TRUNCATE ON enforcement_results
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();

-- 2) 앱 전용 계정: 트리거를 끌 수 없고(소유자 아님), DELETE·TRUNCATE 권한 자체가 없다
--    비밀번호는 여기 적지 않는다. 생성 후 psql의 \password 로 따로 설정한다.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'commissar_app') THEN
        CREATE ROLE commissar_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM commissar_app;
GRANT USAGE ON SCHEMA public TO commissar_app;

-- 모든 테이블: 읽기 + 추가만
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO commissar_app;

-- 상태가 진행되는 테이블만 UPDATE 허용 (판정·감사·집행 원장은 제외)
GRANT UPDATE ON
    analysis_runs,               -- QUEUED → RUNNING → COMPLETED
    analyzer_executions,         -- 분석기 실행 상태
    findings,                    -- OPEN → RESOLVED 등 수명주기
    credential_finding_details,  -- 대응 상태
    exception_requests,          -- REQUESTED → APPROVED → USED / EXPIRED
    developer_risk_profiles,     -- 30일 집계
    integration_deliveries       -- Outbox PENDING → SUCCESS / DEAD_LETTER
TO commissar_app;
-- DELETE / TRUNCATE 는 어떤 테이블에도 주지 않는다.
