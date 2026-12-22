# modules/ — 팀 모듈 자리

| 폴더 | 파트 | 구현할 Protocol (core/app/interfaces.py) | 환경변수 |
|---|---|---|---|
| `p1/`  | PART 1 정적 분석·정제 | `StaticAnalyzer` | `COMMISSAR_STATIC_ANALYZER=modules.p1.<파일>:<클래스>` |
| `p2a/` | PART 2A AI 문맥 분석 | `AIAnalyzer` | `COMMISSAR_AI_ANALYZER=modules.p2a.<파일>:<클래스>` |
| `p2b/` | PART 2B 위험도·정책 | `DecisionEngine` | `COMMISSAR_DECISION_ENGINE=modules.p2b.<파일>:<클래스>` |

출발점으로 `core/app/plugins/` 의 스텁을 복사해 쓰면 된다. Core 코드는 고치지 않는다.
