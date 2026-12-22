"""PART 1 자리 표시용 스텁. 실제 스캐너를 실행하지 않는다.

STUB_ANALYZER_RESULT 환경변수로 결과를 고를 수 있다 (Core 의 ERROR 경로 시험용).
  COMPLETED(기본) | FAILED | TIMEOUT
"""
from __future__ import annotations

import os
from datetime import datetime, timezone

from contracts.models_v1_2_3 import AnalyzerExecution, ExecutionStatus
from core.app.interfaces import ScanContext, StaticAnalysisResult

REQUIRED_ANALYZERS = (("semgrep", "SAST"), ("gitleaks", "SECRET"))


class StubStaticAnalyzer:
    async def analyze(self, ctx: ScanContext) -> StaticAnalysisResult:
        wanted = os.environ.get("STUB_ANALYZER_RESULT", "COMPLETED").upper()
        status = ExecutionStatus(wanted) if wanted in ("COMPLETED", "FAILED", "TIMEOUT") else ExecutionStatus.FAILED
        now = datetime.now(timezone.utc)
        executions = [
            AnalyzerExecution(
                run_id=ctx.run_id,
                analyzer_name=name,
                analyzer_version="stub",
                analyzer_category=category,
                required=True,
                execution_status=status,
                exit_code=0 if status == ExecutionStatus.COMPLETED else 1,
                output_ref="stub://not-executed",
                error_code=None if status == ExecutionStatus.COMPLETED else f"STUB_{status.value}",
                started_at=now,
                completed_at=now,
            )
            for name, category in REQUIRED_ANALYZERS
        ]
        return StaticAnalysisResult(executions=executions, findings=[])
