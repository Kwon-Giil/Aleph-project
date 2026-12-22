"""기본 판정 엔진 (정본 규칙). PART 2B 가 교차 검증·위험도 산식을 붙여 교체·확장할 출발점.

우선순위: BLOCK > ERROR > REVIEW > PASS
  1) SECRET · MALICIOUS_LOGIC · TAMPERING 또는 CRITICAL/HIGH 가 1건이라도 → BLOCK (동반 오류는 사유에 함께 기록)
  2) 필수 분석기(required=True)가 COMPLETED 가 아니거나 실행 기록이 없음 → ERROR (Fail-Closed)
  3) MEDIUM, AI UNCERTAIN, AI DEGRADED → REVIEW
  4) 그 외 → PASS
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from contracts.models_v1_2_3 import (
    AIAnalysisResult,
    AIVerdict,
    AnalyzerExecution,
    Decision,
    ExecutionStatus,
    FindingBundle,
    FindingCategory,
    RiskAssessment,
    Severity,
)
from core.app.interfaces import DecisionOutcome, ScanContext

HARD_CATEGORIES = {FindingCategory.SECRET, FindingCategory.MALICIOUS_LOGIC, FindingCategory.TAMPERING}
HARD_SEVERITIES = {Severity.CRITICAL, Severity.HIGH}

# 위험도 점수: 스텁 산식(판정별 고정값). 2B 가 교차 검증·가산점 산식으로 교체한다.
_SCORE = {Decision.PASS: 0.0, Decision.REVIEW: 50.0, Decision.ERROR: 0.0, Decision.BLOCK: 95.0}
_LEVEL = {Decision.PASS: Severity.INFO, Decision.REVIEW: Severity.MEDIUM,
          Decision.ERROR: Severity.UNKNOWN, Decision.BLOCK: Severity.CRITICAL}


def _run_risk(ctx: ScanContext, decision: Decision, stage: str) -> RiskAssessment:
    return RiskAssessment(
        run_id=ctx.run_id,
        assessment_scope="RUN",
        risk_score=_SCORE[decision],
        risk_level=_LEVEL[decision],
        risk_factors={"method": "fixed-by-decision", "stage": stage},
        assessed_at=datetime.now(timezone.utc),
    )


AI_ANALYZER_NAMES = {"ai-contextual"}
AI_CONFIRMING = {AIVerdict.CONFIRMED, AIVerdict.LIKELY}


def _effective(findings: List[FindingBundle], ai_results: List[AIAnalysisResult]) -> List[FindingBundle]:
    """AI 단독 탐지는 대응 판단이 CONFIRMED/LIKELY 일 때만 확정 위협으로 센다. 나머지는 검토 대상으로 남긴다."""
    confirmed = {a.finding_id for a in ai_results if a.finding_id and a.verdict in AI_CONFIRMING}
    return [f for f in findings if f.analyzer_name not in AI_ANALYZER_NAMES or f.finding_id in confirmed]


class RuleBasedDecisionEngine:
    async def decide(
        self,
        ctx: ScanContext,
        findings: List[FindingBundle],
        executions: List[AnalyzerExecution],
        ai_results: List[AIAnalysisResult],
    ) -> DecisionOutcome:
        stage = ctx.settings.get("stage", "full")
        effective = _effective(findings, ai_results)
        kept = {f.finding_id for f in effective}
        unconfirmed_ai = [f for f in findings if f.finding_id not in kept]
        blocking = [f for f in effective if f.category in HARD_CATEGORIES or f.severity in HARD_SEVERITIES]
        failed = [e for e in executions if e.required and e.execution_status != ExecutionStatus.COMPLETED]

        if blocking:
            reasons = sorted({f"{f.category.value}:{f.rule_id}" for f in blocking})
            reasons += [f"동반 오류: 필수 분석기 {e.analyzer_name}={e.execution_status.value}" for e in failed]
            return DecisionOutcome(decision=Decision.BLOCK, reasons=reasons,
                                   blocking_finding_ids=[f.finding_id for f in blocking],
                                   error_code="REQUIRED_ANALYZER_FAILED" if failed else None,
                                   run_risk=_run_risk(ctx, Decision.BLOCK, stage))

        if failed or (not executions and stage != "prescan"):
            reasons = [f"필수 분석기 {e.analyzer_name}={e.execution_status.value}" for e in failed] or ["필수 분석기 실행 기록 없음"]
            return DecisionOutcome(decision=Decision.ERROR, reasons=reasons,
                                   error_code="REQUIRED_ANALYZER_FAILED" if failed else "NO_ANALYZER_EXECUTION",
                                   run_risk=_run_risk(ctx, Decision.ERROR, stage))

        medium = [f for f in effective if f.severity == Severity.MEDIUM]
        uncertain = [a for a in ai_results if a.verdict == AIVerdict.UNCERTAIN]
        degraded = [a for a in ai_results if a.execution_mode == "DEGRADED"]
        if medium or uncertain or degraded or unconfirmed_ai:
            reasons = [f"MEDIUM:{f.rule_id}" for f in medium]
            reasons += [f"AI 미확정 탐지:{f.category.value}:{f.rule_id}" for f in unconfirmed_ai]
            reasons += ["AI 판단 보류(UNCERTAIN)"] if uncertain else []
            reasons += ["AI 장애로 격하(DEGRADED)"] if degraded else []
            return DecisionOutcome(decision=Decision.REVIEW, reasons=reasons,
                                   run_risk=_run_risk(ctx, Decision.REVIEW, stage))

        return DecisionOutcome(decision=Decision.PASS, reasons=["필수 분석기 완료, 차단·검토 조건 0건"],
                               run_risk=_run_risk(ctx, Decision.PASS, stage))
