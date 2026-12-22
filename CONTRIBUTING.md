# 기여 규칙

## 브랜치·PR
- 작업 순서·이름 규칙·막혔을 때 대처는 README 의 "팀원 필독" 을 먼저 본다.
- `main` 직접 푸시·강제 푸시 금지 (Ruleset). 작업은 `feat/<파트>-<내용>` 브랜치에서 하고 PR 로 병합한다.
- PR 은 리뷰 1명 승인 + CI(`contract-tests`, `secret-scan`) + CodeQL 통과가 필요하다.
- `contracts/`, `core/app/main.py`, `core/app/interfaces.py`, `core/app/prescan.py`, `.github/` 변경은 CODEOWNERS(3A) 승인이 필요하다.

## 정본(contracts/) 변경 절차
1. 필드·Enum 이 꼭 필요하면 먼저 이슈로 제안한다 (`docs/proposals/` 에 문서로 남겨도 된다).
2. 하위 호환(기존 값 유지)이면 v1.2.x 패치, 깨지면 버전을 올리고 전원 공지한다.
3. 자기 모듈 브랜치에서 정본을 고치지 않는다.

## AI 코딩 도구 사용
- 프롬프트 맨 위에 [docs/AI_PROMPT_PACKAGE.md](docs/AI_PROMPT_PACKAGE.md) 를 붙이고, `contracts/models_v1_2_3.py` 와 `core/app/interfaces.py`, 그리고 내 모듈과 관련된 부분만 함께 준다.
- 실제 키·내부 주소·팀원 개인정보를 프롬프트에 넣지 않는다. 예제는 가짜 값만.
- AI 가 만든 코드는 `pytest -q` 와 아래 보안 점검을 통과해야 PR 을 올린다.

## 보안 점검 (PR 전에 스스로)
- [ ] 시크릿 원문이 반환값·로그·예외 메시지·DB 에 남지 않는다 (`[REDACTED]`, `RedactionStatus.SANITIZED`)
- [ ] `REDACTION_FAILED` 증적은 LLM 으로 보내지 않는다
- [ ] 예외가 나도 PASS 가 되지 않는다 (Fail-Closed)
- [ ] 외부 입력(코드·주석·커밋 메시지)은 명령으로 실행하지 않는다 (프롬프트 인젝션·명령 주입)
- [ ] 스캐너는 `--network none --read-only --cap-drop ALL` 로 격리 실행한다
