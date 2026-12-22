"""PART 3A 입구 차단 (Pre-Scan Gate). 스캐너·AI 실행 전에 파일 목록만 보고 즉시 BLOCK 할 항목을 찾는다.

  - 민감 파일(.env*, 키·인증서) 커밋          → SECRET / CRITICAL
  - 게이트 구성 파일을 관리자 외 사용자가 변경 → TAMPERING / CRITICAL
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Iterable, List
from uuid import UUID

from contracts.models_v1_2_3 import (
    CodeGateRequest,
    FindingBundle,
    FindingCategory,
    Severity,
    is_forbidden_secret_file,
)

PRESCAN_ANALYZER = "commissar-prescan"
PROTECTED_PATH_PREFIXES = (".github/workflows/", ".gitea/workflows/", ".github/codeowners", "hooks/")
PROTECTED_FILES = {"jenkinsfile", "codeowners", ".codegate.yml", "gate_cli.py"}


def normalize_path(path: str) -> str:
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def fingerprint(*parts: str) -> str:
    return "sha256:" + hashlib.sha256("|".join(parts).encode()).hexdigest()


def is_protected(path: str) -> bool:
    low = path.lower()
    return low.startswith(PROTECTED_PATH_PREFIXES) or low.split("/")[-1] in PROTECTED_FILES


def prescan(req: CodeGateRequest, run_id: UUID, admin_users: Iterable[str]) -> List[FindingBundle]:
    admins = {a.lower() for a in admin_users}
    repo = req.repository.full_name
    pusher = (req.initiator.username or "").lower()
    now = datetime.now(timezone.utc)
    found: List[FindingBundle] = []
    for raw in req.revision.changed_files:
        path = normalize_path(raw)
        if is_forbidden_secret_file(path):
            found.append(FindingBundle(
                run_id=run_id, repository_full_name=repo, analyzer_name=PRESCAN_ANALYZER,
                rule_id="commissar.prescan.forbidden-secret-file", category=FindingCategory.SECRET,
                severity=Severity.CRITICAL, file_path=path,
                title="민감 파일 커밋 (.env / 키 / 인증서)",
                description="환경파일·개인키·인증서 파일은 저장소에 커밋할 수 없습니다.",
                remediation="파일을 커밋에서 제거하고 .gitignore에 등록하세요. 이미 노출된 값은 폐기·재발급이 필요합니다.",
                fingerprint=fingerprint(repo, "forbidden-secret-file", path), observed_at=now))
        if is_protected(path) and pusher not in admins:
            found.append(FindingBundle(
                run_id=run_id, repository_full_name=repo, analyzer_name=PRESCAN_ANALYZER,
                rule_id="commissar.prescan.gate-tampering", category=FindingCategory.TAMPERING,
                severity=Severity.CRITICAL, file_path=path,
                title="게이트 설정·워크플로 무단 변경",
                description="보안 게이트를 구성하는 파일은 보안 관리자만 변경할 수 있습니다.",
                remediation="보안 관리자(CODEOWNERS)의 승인을 받아 변경하세요.",
                fingerprint=fingerprint(repo, "gate-tampering", path), observed_at=now))
    return found
