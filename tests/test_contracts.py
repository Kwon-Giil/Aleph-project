"""DB 없이 도는 계약 시험. 팀원이 모듈을 교체하면 같은 시험이 그 모듈에도 그대로 돌아야 한다.

    pytest -q
    COMMISSAR_STATIC_ANALYZER=modules.p1.analyzer:MyAnalyzer pytest -q   # 내 모듈로 시험
"""
from __future__ import annotations

import asyncio
import importlib
import os
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from contracts.models_v1_2_3 import (
    AIAnalysisResult,
    AIVerdict,
    AnalyzerExecution,
    CodeGateRequest,
    Decision,
    ExecutionStatus,
    FindingBundle,
    FindingCategory,
    RedactionStatus,
    Severity,
)
from core.app.interfaces import AIAnalysisOutput, AIAnalyzer, DecisionEngine, ScanContext, StaticAnalysisResult, StaticAnalyzer
from core.app.prescan import prescan

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "docs", "examples", "code_gate_request.gitea_hook.json")


def load(spec: str):
    mod, _, cls = spec.partition(":")
    return getattr(importlib.import_module(mod), cls)()


STATIC = os.environ.get("COMMISSAR_STATIC_ANALYZER", "core.app.plugins.static_stub:StubStaticAnalyzer")
AI = os.environ.get("COMMISSAR_AI_ANALYZER", "core.app.plugins.ai_stub:StubAIAnalyzer")
DECISION = os.environ.get("COMMISSAR_DECISION_ENGINE", "core.app.plugins.decision_rules:RuleBasedDecisionEngine")


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def req() -> CodeGateRequest:
    with open(SAMPLE, encoding="utf-8") as fh:
        return CodeGateRequest.model_validate_json(fh.read())


@pytest.fixture
def ctx(req) -> ScanContext:
    return ScanContext(request=req, run_id=uuid4())


def finding(ctx, category=FindingCategory.SAST, severity=Severity.LOW, rule="rule.x") -> FindingBundle:
    return FindingBundle(run_id=ctx.run_id, repository_full_name=ctx.request.repository.full_name,
                         fingerprint="sha256:test", rule_id=rule, analyzer_name="test", category=category,
                         severity=severity, title="t", description="d", observed_at=datetime.now(timezone.utc))


def execution(ctx, status=ExecutionStatus.COMPLETED, required=True) -> AnalyzerExecution:
    now = datetime.now(timezone.utc)
    return AnalyzerExecution(run_id=ctx.run_id, analyzer_name="semgrep", analyzer_category="SAST",
                             required=required, execution_status=status, started_at=now, completed_at=now)


def ai(ctx, verdict=AIVerdict.LIKELY, mode="LIVE", finding_id=None) -> AIAnalysisResult:
    return AIAnalysisResult(run_id=ctx.run_id, finding_id=finding_id, model_provider="t", model_name="t", execution_mode=mode,
                            analysis_status=ExecutionStatus.COMPLETED, verdict=verdict, rationale="r",
                            input_redaction_status=RedactionStatus.SANITIZED,
                            analyzed_at=datetime.now(timezone.utc))


# --- 규격 준수 -----------------------------------------------------------------------------------
def test_plugins_follow_protocols():
    assert isinstance(load(STATIC), StaticAnalyzer)
    assert isinstance(load(AI), AIAnalyzer)
    assert isinstance(load(DECISION), DecisionEngine)


def test_static_analyzer_returns_contract(ctx):
    out = run(load(STATIC).analyze(ctx))
    assert isinstance(out, StaticAnalysisResult)
    assert out.executions, "필수 분석기 실행 기록이 최소 1건 있어야 한다"
    for e in out.executions:
        assert e.run_id == ctx.run_id
    for f in out.findings:
        assert f.run_id == ctx.run_id
        for ev in f.evidences:
            assert ev.redaction_status != RedactionStatus.REDACTION_FAILED or not ev.sanitized_content


def test_ai_analyzer_returns_contract(ctx):
    out = run(load(AI).analyze(ctx, []))
    assert isinstance(out, AIAnalysisOutput)
    for a in out.results:
        assert isinstance(a, AIAnalysisResult) and a.run_id == ctx.run_id
        assert a.input_redaction_status != RedactionStatus.REDACTION_FAILED
    ids = {f.finding_id for f in out.new_findings}
    for f in out.new_findings:
        assert f.run_id == ctx.run_id
    assert ids <= {a.finding_id for a in out.results}, "AI 단독 탐지마다 같은 finding_id 의 판단이 있어야 한다"


# --- 판정 우선순위 (BLOCK > ERROR > REVIEW > PASS) ------------------------------------------------
@pytest.mark.parametrize("category,severity,expected", [
    (FindingCategory.SECRET, Severity.LOW, Decision.BLOCK),
    (FindingCategory.MALICIOUS_LOGIC, Severity.MEDIUM, Decision.BLOCK),
    (FindingCategory.TAMPERING, Severity.LOW, Decision.BLOCK),
    (FindingCategory.SAST, Severity.HIGH, Decision.BLOCK),
    (FindingCategory.SAST, Severity.MEDIUM, Decision.REVIEW),
    (FindingCategory.SAST, Severity.LOW, Decision.PASS),
])
def test_decision_by_finding(ctx, category, severity, expected):
    out = run(load(DECISION).decide(ctx, [finding(ctx, category, severity)], [execution(ctx)], []))
    assert out.decision == expected


def test_block_wins_over_error(ctx):
    out = run(load(DECISION).decide(ctx, [finding(ctx, FindingCategory.SECRET)],
                                    [execution(ctx, ExecutionStatus.FAILED)], []))
    assert out.decision == Decision.BLOCK


def test_required_analyzer_failure_is_error(ctx):
    for status in (ExecutionStatus.FAILED, ExecutionStatus.TIMEOUT, ExecutionStatus.SKIPPED):
        out = run(load(DECISION).decide(ctx, [], [execution(ctx, status)], []))
        assert out.decision == Decision.ERROR, status


def test_optional_analyzer_failure_is_not_error(ctx):
    out = run(load(DECISION).decide(ctx, [], [execution(ctx), execution(ctx, ExecutionStatus.FAILED, required=False)], []))
    assert out.decision == Decision.PASS


def test_no_execution_is_error(ctx):
    assert run(load(DECISION).decide(ctx, [], [], [])).decision == Decision.ERROR


def test_ai_uncertain_or_degraded_is_review(ctx):
    for a in (ai(ctx, AIVerdict.UNCERTAIN), ai(ctx, mode="DEGRADED")):
        assert run(load(DECISION).decide(ctx, [], [execution(ctx)], [a])).decision == Decision.REVIEW


# --- 입구 차단 -------------------------------------------------------------------------------------
def test_prescan_blocks_env_and_keys(req):
    req.revision.changed_files = ["config/.env", "deploy/server.pem", ".env.example", "src/app.py"]
    hits = prescan(req, uuid4(), admin_users=["admin"])
    assert sorted(h.file_path for h in hits) == ["config/.env", "deploy/server.pem"]
    assert all(h.category == FindingCategory.SECRET for h in hits)


def test_prescan_tampering_only_for_non_admin(req):
    req.revision.changed_files = [".gitea/workflows/test.yml", "Jenkinsfile"]
    req.initiator.username = "dev01"
    assert len(prescan(req, uuid4(), admin_users=["admin"])) == 2
    req.initiator.username = "admin"
    assert prescan(req, uuid4(), admin_users=["admin"]) == []


# --- AI 단독 탐지 (참조 맵 G1) ----------------------------------------------------------------------
def ai_finding(ctx) -> FindingBundle:
    f = finding(ctx, FindingCategory.MALICIOUS_LOGIC, Severity.HIGH, rule="ai.logic-bomb")
    return f.model_copy(update={"analyzer_name": "ai-contextual"})


def test_ai_only_detection_confirmed_blocks(ctx):
    f = ai_finding(ctx)
    out = run(load(DECISION).decide(ctx, [f], [execution(ctx)], [ai(ctx, AIVerdict.LIKELY, finding_id=f.finding_id)]))
    assert out.decision == Decision.BLOCK and f.finding_id in out.blocking_finding_ids


def test_ai_only_detection_unconfirmed_is_review(ctx):
    f = ai_finding(ctx)
    out = run(load(DECISION).decide(ctx, [f], [execution(ctx)], [ai(ctx, AIVerdict.UNCERTAIN, finding_id=f.finding_id)]))
    assert out.decision == Decision.REVIEW
