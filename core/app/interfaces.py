"""
커밋사르(Commissar) 모듈 연결 규격 v1.2.3 — Core 와 각 파트 모듈 사이의 계약

규칙
  1. 각 파트 모듈은 아래 Protocol 중 하나를 구현한 클래스 하나를 제공한다.
  2. 입출력은 contracts/models_v1_2_3.py 의 정본 모델만 쓴다. 새 필드·Enum 값을 임의로 만들지 않는다.
  3. Core 는 환경변수로 어떤 구현을 쓸지 고른다. Core 코드를 고치지 않고 모듈만 교체한다.
       COMMISSAR_STATIC_ANALYZER = "패키지.모듈:클래스"   (PART 1)
       COMMISSAR_AI_ANALYZER     = "패키지.모듈:클래스"   (PART 2A)
       COMMISSAR_DECISION_ENGINE = "패키지.모듈:클래스"   (PART 2B)
  4. 모듈 안에서 예외가 나면 Core 는 그 실행을 ERROR 로 마감한다(Fail-Closed).
     모듈이 스스로 장애를 표현하고 싶으면 예외 대신 실패 상태를 담아 반환한다
     (예: AnalyzerExecution.execution_status=FAILED, AIAnalysisResult.execution_mode="DEGRADED").
  5. 모듈은 DB 에 직접 쓰지 않는다. 결과를 반환하면 Core 가 한 트랜잭션으로 저장한다.
  6. 시크릿 원문은 반환값·로그 어디에도 넣지 않는다. 증적은 RedactionStatus.SANITIZED 로 정제한 뒤 반환한다.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, Field

from contracts.models_v1_2_3 import (
    AIAnalysisResult,
    AnalyzerExecution,
    CodeGateRequest,
    Decision,
    FindingBundle,
    RiskAssessment,
)

INTERFACE_VERSION = "1.2.3"


@dataclass(frozen=True)
class ScanContext:
    """Core 가 모듈에 넘겨주는 실행 문맥 (읽기 전용)."""

    request: CodeGateRequest
    run_id: UUID
    # 검사 대상 코드가 풀려 있는 디렉터리 (읽기 전용 마운트).
    # v1.2.3 에서는 코드 전달 방식(docs/proposals/v1.2.4-code-bundle.md)이 확정 전이라 None 일 수 있다.
    # None 이면 정적 분석 모듈은 "검사 불가"를 FAILED/SKIPPED 로 표현해야 하며 PASS 를 만들어서는 안 된다.
    workspace: Optional[Path] = None
    settings: dict = field(default_factory=dict)


class StaticAnalysisResult(BaseModel):
    """PART 1 → Core. 실행 기록과 정규화·정제된 탐지 결과."""

    executions: List[AnalyzerExecution] = Field(default_factory=list)
    findings: List[FindingBundle] = Field(default_factory=list)


class AIAnalysisOutput(BaseModel):
    """PART 2A → Core.

    results      : 기존 Finding 에 대한 판단(finding_id 지정) 또는 실행 전체 소견(finding_id=None)
    new_findings : 정적 도구가 놓쳐 AI 가 처음 찾은 문제 (참조 맵 G1). analyzer_name="ai-contextual",
                   category 는 보통 MALICIOUS_LOGIC. 각 항목마다 results 에 같은 finding_id 의 판단을 하나 넣는다.
    """

    results: List[AIAnalysisResult] = Field(default_factory=list)
    new_findings: List[FindingBundle] = Field(default_factory=list)


class DecisionOutcome(BaseModel):
    """PART 2B → Core. Core 가 이 값으로 PolicyDecision 을 만든다(INSERT 전용)."""

    decision: Decision
    reasons: List[str] = Field(default_factory=list)
    blocking_finding_ids: List[UUID] = Field(default_factory=list)
    error_code: Optional[str] = None
    run_risk: Optional[RiskAssessment] = None              # assessment_scope="RUN"
    finding_risks: List[RiskAssessment] = Field(default_factory=list)  # assessment_scope="FINDING"


@runtime_checkable
class StaticAnalyzer(Protocol):
    """PART 1 (1A 실행기 + 1B 정제·정규화). Semgrep·Gitleaks 등을 격리 실행하고 FindingBundle 로 돌려준다."""

    async def analyze(self, ctx: ScanContext) -> StaticAnalysisResult: ...


@runtime_checkable
class AIAnalyzer(Protocol):
    """PART 2A. 정제된 FindingBundle 과 문맥을 받아 AIAnalysisOutput 을 돌려준다.

    - input_redaction_status 가 REDACTION_FAILED / RESTRICTED 인 증적은 LLM 에 보내지 않는다.
    - 개발자 위반 이력·HMAC 지문·시크릿 원문은 프롬프트에 넣지 않는다.
    - 정적 도구가 놓친 악성 로직은 new_findings 에 FindingBundle(category=MALICIOUS_LOGIC 등)로 만들어 넣는다(AI 단독 탐지).
    - LLM 장애·시간 초과는 예외 대신 execution_mode="DEGRADED" 결과로 돌려준다.
    """

    async def analyze(self, ctx: ScanContext, findings: List[FindingBundle]) -> AIAnalysisOutput: ...


@runtime_checkable
class DecisionEngine(Protocol):
    """PART 2B. 우선순위 BLOCK > ERROR > REVIEW > PASS 로 최종 판정을 내린다.

    findings 에는 정적 분석 결과와 AI 단독 탐지(new_findings)가 합쳐져 들어온다.
    AI 단독 탐지는 대응하는 AIAnalysisResult 의 verdict 가 CONFIRMED / LIKELY 일 때만 차단 근거로 쓴다.
    """

    async def decide(
        self,
        ctx: ScanContext,
        findings: List[FindingBundle],
        executions: List[AnalyzerExecution],
        ai_results: List[AIAnalysisResult],
    ) -> DecisionOutcome: ...
