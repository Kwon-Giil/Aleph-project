# AI 에이전트 접근 정책 (사람용)

팀원마다 다른 AI 를 쓴다 (Grok, Gemini, GPT, Claude 등). 어떤 도구든 **사람 계정의 권한 안에서만** 움직이게 하고,
최종 병합은 사람이 한다. 커밋사르가 막으려는 위협(AI 코딩 도구가 실수로 시크릿·악성 코드를 넣는 것)을 우리 저장소에서 먼저 지킨다.

## 1. 도구 유형별 규칙
| 유형 | 예 | 저장소 접근 | 규칙 |
|---|---|---|---|
| 대화형 (복사·붙여넣기) | Grok, Gemini·ChatGPT·Claude 웹 | 없음 | 프롬프트에 실제 키·내부 주소·팀원 정보를 넣지 않는다. 결과는 본인이 커밋 |
| 로컬 에이전트 | Claude Code, Codex CLI, Gemini CLI, Cursor | 본인 PC 의 git 자격 증명 | 본인 권한(쓰기)만큼만. `main` 보호·PR·CI 가 그대로 걸린다 |
| GitHub 앱형 에이전트 | Copilot coding agent, Claude GitHub App, Gemini Code Assist 등 | 앱 설치 권한 | **저장소 소유자만 설치**. 이 저장소 하나에만, 최소 권한으로 |

## 2. 저장소 설정 (소유자)
- Settings → Actions → General
  - Workflow permissions: **Read repository contents** (기본 읽기 전용)
  - **"Allow GitHub Actions to create and approve pull requests" 끄기** (워크플로·에이전트가 스스로 PR 승인 금지)
  - Fork pull request workflows: **Require approval for all external contributors**
- Ruleset `main-protect`: PR 필수, 승인 1, **Require review from Code Owners**, 상태 체크(contract-tests, secret-scan), 강제 푸시 금지
  → 에이전트가 무엇을 하든 `main` 에는 사람 리뷰 없이 들어가지 않는다.
- Settings → Integrations → GitHub Apps: 설치된 앱을 주기적으로 확인하고, 쓰지 않는 앱은 제거한다.
- Copilot coding agent / Agentic autofix: 팀이 합의하기 전까지 끈다.

## 3. 토큰 (각 팀원)
- 에이전트에 토큰이 필요하면 **Fine-grained PAT** 만: 이 저장소 하나, Contents·Pull requests 읽기/쓰기, Administration·Secrets·Workflows 권한 없음, 만료 30일.
- Classic PAT, 모든 저장소 접근 토큰은 쓰지 않는다. 토큰을 에이전트 설정 파일에 평문으로 두고 커밋하지 않는다.

## 4. 추적
- 에이전트가 만든 브랜치는 `ai/` 로 시작, 커밋에 `AI-Assisted-By: <도구>` 를 남긴다.
- PR 템플릿에 사용한 AI 를 적는다. 발표 때 "어느 모듈을 어떤 AI 로, 사람이 무엇을 검증했는지"의 근거가 된다.
- 에이전트용 지시는 `AGENTS.md` 하나로 관리한다 (`CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md` 는 AGENTS.md 를 가리키기만 한다).
