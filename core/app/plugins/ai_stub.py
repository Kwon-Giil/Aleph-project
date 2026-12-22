"""PART 2A 자리 표시용 스텁. LLM 을 호출하지 않고 '평가 안 함' 한 건을 돌려준다.

execution_mode="STUB" 는 기본 판정 규칙에서 무시된다(DEGRADED 와 구분).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from contracts.models_v1_2_3 import AIAnalysisResult, AIVerdict, ExecutionStatus, FindingBundle, RedactionStatus
from core.app.interfaces import AIAnalysisOutput, ScanContext


class StubAIAnalyzer:
    async def analyze(self, ctx: ScanContext, findings: List[FindingBundle]) -> AIAnalysisOutput:
        return AIAnalysisOutput(results=[
            AIAnalysisResult(
                run_id=ctx.run_id,
                finding_id=None,
                model_provider="stub",
                model_name="none",
                execution_mode="STUB",
                analysis_status=ExecutionStatus.SKIPPED,
                verdict=AIVerdict.NOT_ASSESSED,
                rationale="PART 2A AI 문맥 분석 모듈 자리 (스텁: 미실행)",
                input_redaction_status=RedactionStatus.NOT_REQUIRED,
                analyzed_at=datetime.now(timezone.utc),
            )
        ])
