# Commissar (커밋사르) — AI Code Gate

> 콘클라베(Conclave) · 프로젝트 인퀴지션(Inquisition)
> 코드가 병합·배포되기 전에 정적 분석 + AI 문맥 판별로 위험한 변경을 막는 CI/CD 보안 게이트

<!-- ====================================================================================
     TEAM-GUIDE:START
     아래 "팀원 필독" 부분은 개발 기간용 사용 안내다.
     프로젝트가 끝나면 docs/TEAM_MANUAL.md 로 옮기고, README 는 프로젝트 소개 문서로 바꾼다.
     ==================================================================================== -->

## 팀원 필독: 이 저장소를 쓰기 전에

### 0. 먼저 알아야 할 세 가지
1. **이 저장소는 공개(Public)다.** 커밋한 내용은 전 세계에 보이고, 나중에 지워도 이력·포크·캐시에 남는다.
2. **`main` 에는 직접 올릴 수 없다.** 모든 변경은 브랜치 → PR → 리뷰 1명 + 자동 검사 통과 → 병합이다.
3. **이 저장소는 우리 제품 코드만 둔다.** 시험용 가짜 시크릿·악성 코드 샘플·공격 페이로드는 테스트 저장소에 둔다.

### 1. 처음 한 번만 할 것
- **GitHub 이메일 숨기기** (공개 저장소는 커밋에 이메일이 찍힌다)
  - GitHub → Settings → Emails → **Keep my email addresses private** 와 **Block command line pushes that expose my email** 켜기
  - 그 화면에 나오는 `숫자+아이디@users.noreply.github.com` 주소를 git 에 등록:
    ```bash
    git config --global user.name  "내GitHub아이디"
    git config --global user.email "숫자+아이디@users.noreply.github.com"
    ```
- **2단계 인증(2FA)** 켜기 (GitHub → Settings → Password and authentication)
- **푸시 인증**: GitHub 비밀번호로는 푸시되지 않는다. GitHub CLI(`gh auth login`) 또는 SSH 키를 쓴다.
  토큰이 꼭 필요하면 **Fine-grained PAT** (이 저장소 하나, Contents·Pull requests 읽기/쓰기, 만료 30일)만.
- 저장소 받기와 개발 환경:
  ```bash
  git clone https://github.com/Kwon-Giil/<저장소이름>.git
  cd <저장소이름>
  python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
  pip install -r requirements-dev.txt
  pytest -q                                              # 전부 통과하면 준비 완료
  ```

### 2. 매일 작업하는 순서
```bash
git switch main && git pull                      # ① 최신 main 받기
git switch -c feat/p1-semgrep-runner             # ② 내 브랜치 만들기 (이름 규칙은 아래)
# ... 코드 작성 ...
pytest -q                                        # ③ 계약 시험 통과 확인
git add <바꾼 파일만>                             # ④ git add . 대신 파일을 골라서 (실수로 .env 올리는 것 방지)
git commit -m "feat(p1): semgrep 격리 실행기 추가"
git push -u origin feat/p1-semgrep-runner        # ⑤ 내 브랜치로 푸시
# ⑥ GitHub 에서 Pull Request 생성 → 템플릿 체크리스트 채우기 → 리뷰어 지정
```
- 작업 중 `main` 이 바뀌었으면: `git switch main && git pull && git switch <내브랜치> && git merge main`
- PR 이 병합되면 브랜치는 삭제해도 된다. 다음 작업은 다시 ①부터.

### 3. 이름 규칙
| 대상 | 규칙 | 예 |
|---|---|---|
| 브랜치 | `<종류>/<파트>-<내용>` | `feat/p2a-llm-adapter`, `fix/core-idempotency`, `docs/readme` |
| AI 에이전트가 만든 브랜치 | `ai/<파트>-<내용>` | `ai/p1-sanitizer` |
| 커밋 메시지 | `<종류>(<파트>): <한 줄 요약>` | `feat(p2b): 교차 검증 가산점 추가` |
| 종류 | `feat` 기능, `fix` 수정, `test` 시험, `docs` 문서, `refactor` 정리, `chore` 기타 | |
| 파트 | `p1` 정적 분석, `p2a` AI, `p2b` 판정, `core`(3A), `ci`(3B), `infra`(4A), `ops`(4B) | |

### 4. 절대 커밋하면 안 되는 것
- 실제 API 키·토큰·비밀번호·웹훅 URL·DB 접속 문자열 (값은 `.env.example` 에 **이름만**)
- `.env`, `*.pem`, `*.key`, `credentials.json` 같은 파일 (`.gitignore` 에 등록돼 있지만 `git add -f` 로 억지로 넣지 말 것)
- 랩·서버의 실제 IP·도메인, Discord 서버·채널 ID, 팀원 개인 이메일·전화번호
- 시험용 가짜 시크릿·악성 코드 샘플 (→ 테스트 저장소)
- 큰 파일·빌드 결과물·가상환경 (`.venv/`, `node_modules/`, 이미지·영상)

### 5. 막혔을 때
| 상황 | 할 일 |
|---|---|
| 푸시가 **"Push protection"** 으로 거부됨 | 커밋에 시크릿이 들어간 것. **우회(bypass) 버튼을 누르지 말고** 해당 줄을 지운 뒤 `git commit --amend` 로 고쳐 다시 푸시. 오탐 같으면 팀장(3A)에게 먼저 물어본다 |
| 실수로 **진짜 키**가 이미 올라감 | ① 바로 팀 채널에 알리기 ② **그 키를 발급처에서 폐기·재발급** (이게 1순위. 이력 지우기로는 해결 안 됨) ③ 3A 와 함께 정리. 혼자 강제 푸시로 이력을 지우려 하지 말 것 |
| `main` 에 푸시가 거부됨 | 정상이다. 브랜치를 만들어 PR 로 올린다 |
| PR 의 `contract-tests` 가 빨간색 | PR 화면 → Details 로 실패한 시험 확인 → 로컬에서 `pytest -q` 로 재현해 고친다 |
| PR 의 `secret-scan` 이 빨간색 | 시크릿(또는 시크릿처럼 보이는 문자열)이 들어 있다. 로그는 마스킹돼 있으니 파일·줄 위치를 보고 지운다 |
| CodeQL 이 High 이상을 지적 | 지적한 줄을 고친다. 오탐이면 PR 에 이유를 적고 리뷰어와 상의 |
| 리뷰어가 "Code Owners 승인 필요"로 막힘 | `contracts/`, `core/app/main.py`·`interfaces.py`·`prescan.py`, `.github/`, `AGENTS.md` 를 건드린 것. 꼭 필요한 변경이면 3A 에게 리뷰 요청 |
| 병합 충돌(conflict) | `git merge main` 후 충돌 표시(`<<<<<<<`)를 정리 → 시험 → 커밋. 모르겠으면 혼자 지우지 말고 같이 본다 |

### 6. 정본(contracts/)과 Core 는 건드리지 않는다
- `contracts/` 의 스키마·모델은 **전원이 똑같은 파일을 import 만** 한다. 내 브랜치에서 필드·Enum 을 바꾸면 다른 사람 모듈이 깨진다.
- 바꿔야 하면: 이슈로 제안 → `docs/proposals/` 에 문서 → 3A 승인 PR 하나로만 바꾼다.
- 모듈은 `modules/<p1|p2a|p2b>/` 아래에 만들고, Core 는 환경변수로 내 모듈을 연결한다 (아래 "모듈 붙이는 법").

### 7. AI 도구 쓸 때
- 어떤 AI 를 써도 된다 (Grok, Gemini, GPT, Claude 등). 대신:
  - 프롬프트 맨 위에 [docs/AI_PROMPT_PACKAGE.md](docs/AI_PROMPT_PACKAGE.md) 의 "0. 공통 시스템 컨텍스트"와 내 파트 프롬프트를 붙인다.
  - 프롬프트에 실제 키·내부 주소·팀원 정보를 넣지 않는다.
  - AI 가 만든 코드도 **내가 읽고 이해한 뒤** 커밋한다. 시험이 통과해도 이해 못 한 코드는 올리지 않는다.
  - PR 템플릿의 "사용한 AI / 사람이 확인한 것"을 채운다.
- 저장소에 직접 접근하는 에이전트(Claude Code, Codex, Gemini CLI, Cursor 등)는 [AGENTS.md](AGENTS.md) 를 따른다.
  GitHub 앱형 에이전트 설치는 저장소 소유자만 한다. 자세한 정책: [docs/AI_AGENT_POLICY.md](docs/AI_AGENT_POLICY.md)

### 8. 리뷰할 때 (리뷰어)
- PR 템플릿 체크리스트가 다 채워졌는지, 자동 검사가 모두 초록색인지 본다.
- 시크릿·내부 주소가 없는지, 예외가 났을 때 PASS 로 끝나는 경로가 없는지(Fail-Closed) 본다.
- 모르는 부분은 승인하지 말고 질문한다. **승인 = 내가 이 코드를 같이 책임진다**는 뜻이다.

<!-- TEAM-GUIDE:END -->

---

## 무엇을 하나
- **입구 차단**: `.env`·키 파일 커밋, 게이트 설정 무단 변경(TAMPERING)을 스캐너 실행 전에 즉시 차단
- **정적 분석**: Semgrep·Gitleaks 를 네트워크 없는 격리 컨테이너에서 실행 (PART 1)
- **AI 문맥 판별**: 정적 도구가 놓친 로직 봄·인증 우회 탐지, 오탐 판별 (PART 2A)
- **정책 판정**: `BLOCK > ERROR > REVIEW > PASS` 우선순위, 장애 시 Fail-Closed (PART 2B)
- **불변 판정 원장 + 관제**: 판정·감사 기록은 수정·삭제 불가, Wazuh·Shuffle·Discord 로 전달 (Transactional Outbox)

## 저장소 구조
```
contracts/                 정본 (전원 import 만, 수정 금지 — 변경은 3A 승인 PR)
  schema_v1_2_3.sql        PostgreSQL 15+ 테이블 16개
  models_v1_2_3.py         Pydantic v2 공통 모델·Enum·입구 차단 검증기
  02_hardening.sql         판정·감사·집행 원장 불변화 트리거 + 앱 전용 계정
core/
  app/main.py              게이트 Core API (PART 3A)
  app/interfaces.py        ★ 모듈 연결 규격 — 각 파트는 이 Protocol 을 구현한다
  app/prescan.py           입구 차단 규칙
  app/plugins/             기본 구현(스텁) — 팀 모듈로 교체될 자리
  Dockerfile
modules/p1 · p2a · p2b     팀 모듈 자리
tests/test_contracts.py    DB 없이 도는 계약 시험 (내 모듈로도 그대로 돌려야 함)
tools/test_client.py       Core 수동 시험 도구
docs/                      AI 프롬프트 패키지, AI 에이전트 정책, 예제 데이터, 변경 제안
AGENTS.md                  AI 코딩 에이전트용 규칙
```

## 모듈 붙이는 법 (각 파트 공통)
1. `core/app/interfaces.py` 에서 내 파트의 Protocol 을 확인한다.
   | 파트 | Protocol | 기본(스텁) |
   |---|---|---|
   | PART 1 정적 분석·정제 | `StaticAnalyzer.analyze(ctx) -> StaticAnalysisResult` | `plugins/static_stub.py` |
   | PART 2A AI 문맥 분석 | `AIAnalyzer.analyze(ctx, findings) -> AIAnalysisOutput` | `plugins/ai_stub.py` |
   | PART 2B 위험도·정책 | `DecisionEngine.decide(ctx, findings, executions, ai_results) -> DecisionOutcome` | `plugins/decision_rules.py` |
2. `modules/<파트>/` 아래에 구현 클래스를 만든다. (Core 코드는 고치지 않는다)
3. 계약 시험을 내 모듈로 돌린다.
   ```bash
   COMMISSAR_STATIC_ANALYZER=modules.p1.analyzer:Analyzer pytest -q
   ```
4. Core 에서 쓰려면 같은 환경변수를 Core 컨테이너에 준다.

## 로컬 실행 (Docker)
```bash
cp .env.example db.env     # POSTGRES_PASSWORD 만 채우기
cp .env.example core.env   # PGPASSWORD, GATE_HMAC_SECRET(openssl rand -hex 32) 채우기
docker compose -f docker-compose.example.yml up -d --build
docker exec -it commissar-db psql -U commissar -d commissar -c "\password commissar_app"
curl -s http://127.0.0.1:8088/health
GATE_API_URL=http://127.0.0.1:8088 GATE_HMAC_SECRET=<core.env 값> python3 tools/test_client.py pass
```
`db.env`, `core.env` 는 `.gitignore` 에 등록돼 있다. 절대 `git add -f` 하지 말 것.

## API
| Method | Path | 설명 |
|---|---|---|
| POST | `/api/v1/code-gate/scan` | `CodeGateRequest` 접수. 입구 위반이면 200 + BLOCK, 아니면 202 + `run_id` |
| GET | `/api/v1/code-gate/runs/{run_id}` | 판정 조회 (CLI 가 2초 간격 폴링, 90초 넘으면 Fail-Closed) |
| GET | `/health` | 상태 |

서명: `X-CodeGate-Timestamp` (unix 초) + `X-CodeGate-Signature` = hex(HMAC-SHA256(secret, `"{ts}\n{METHOD}\n{path}\n" + body`)), 허용 오차 5분.

## 문서
- 기여 규칙: [CONTRIBUTING.md](CONTRIBUTING.md)
- AI 에게 모듈을 맡길 때: [docs/AI_PROMPT_PACKAGE.md](docs/AI_PROMPT_PACKAGE.md)
- AI 에이전트 접근 규칙: [AGENTS.md](AGENTS.md) (에이전트용), [docs/AI_AGENT_POLICY.md](docs/AI_AGENT_POLICY.md) (사람·설정용)
- 미결 제안: [docs/proposals/v1.2.4-code-bundle.md](docs/proposals/v1.2.4-code-bundle.md) (검사 대상 코드 전달 방식)

## 상태
- Core 0.2: 입구 차단·서명·멱등키·판정·Outbox 기록 동작. PART 1·2A 는 스텁.
