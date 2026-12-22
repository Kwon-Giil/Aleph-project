"""
Core 수동 시험 클라이언트 (표준 라이브러리만 사용)
사용: GATE_API_URL=http://host:8088 GATE_HMAC_SECRET=... python3 test_client.py <시나리오>
시나리오: pass | env | tamper | admin-tamper | dup | badsig
"""
import hashlib, hmac, json, os, sys, time, uuid
from datetime import datetime, timezone
import urllib.request, urllib.error

URL = os.environ.get("GATE_API_URL", "http://127.0.0.1:8088").rstrip("/")
SECRET = os.environ["GATE_HMAC_SECRET"].encode()


def sign(ts, method, path, body):
    return hmac.new(SECRET, f"{ts}\n{method}\n{path}\n".encode() + body, hashlib.sha256).hexdigest()


def call(method, path, body=b"", bad=False):
    ts = str(int(time.time()))
    sig = sign(ts, method, path, body)
    if bad:
        sig = "0" * 64
    req = urllib.request.Request(URL + path, data=body if method == "POST" else None, method=method,
                                 headers={"Content-Type": "application/json", "X-CodeGate-Timestamp": ts,
                                          "X-CodeGate-Signature": sig})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def payload(files, user="dev01", key=None):
    sha = uuid.uuid4().hex + "abcdefgh"
    return {
        "trigger": {"event_type": "PUSH"},
        "repository": {"scm_provider": "GITEA", "repository_id": "1", "owner": "example-owner",
                       "name": "qa-dummy", "visibility": "PRIVATE"},
        "revision": {"head_sha": sha, "source_ref": "refs/heads/main", "changed_files": files},
        "initiator": {"username": user, "actor_type": "HUMAN"},
        "execution": {"ci_provider": "GITEA_HOOK", "pipeline_id": "pre-receive", "ci_run_id": sha[:12],
                      "runner_type": "SELF_HOSTED"},
        "gate": {"gate_stage": "PRE_MERGE"},
        "authentication": {"auth_provider": "GITEA", "auth_method": "NONE"},
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "tracking": {"idempotency_key": key or f"test:{sha}"},
        "github_native_security": {"enabled": False},
    }


def scan(p, bad=False):
    body = json.dumps(p).encode()
    code, res = call("POST", "/api/v1/code-gate/scan", body, bad)
    print("POST", code, res)
    if code == 202:
        for _ in range(45):
            time.sleep(2)
            c, r = call("GET", f"/api/v1/code-gate/runs/{res['run_id']}")
            if r.get("decision"):
                print("GET ", c, {k: r[k] for k in ("status", "decision", "reasons", "error_code")})
                return r
        print("시간 초과 → Fail-Closed")
    return res


if __name__ == "__main__":
    s = sys.argv[1] if len(sys.argv) > 1 else "pass"
    if s == "pass":
        scan(payload(["automation/test_login.py", "README.md"]))
    elif s == "env":
        scan(payload(["config/.env", "src/app.py"]))
    elif s == "tamper":
        scan(payload([".gitea/workflows/test.yml"], user="dev01"))
    elif s == "admin-tamper":
        scan(payload([".gitea/workflows/test.yml"], user=os.environ.get("ADMIN_USER", "admin")))
    elif s == "dup":
        p = payload(["README.md"], key="test:fixed-dup-key")
        scan(p); p2 = payload(["README.md"], key="test:fixed-dup-key"); scan(p2)
    elif s == "badsig":
        scan(payload(["README.md"]), bad=True)
