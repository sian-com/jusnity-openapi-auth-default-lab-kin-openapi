#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：正しいキー・トークンを持つ利用者の閲覧・作成が、どの入口でも壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「資格情報を付けない要求で、保護されたはずの
#      目録と限定文書を読む」操作が成立しないこと
# 修正前の構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48820}"
BASE_URL="http://127.0.0.1:${PORT}"
LAB_KEY_CATALOG="${LAB_KEY_CATALOG:-lab-demo-key-catalog}"
LAB_TOKEN_READER="${LAB_TOKEN_READER:-lab-demo-token-reader}"
LAB_TOKEN_WRITER="${LAB_TOKEN_WRITER:-lab-demo-token-writer}"
LAB_TOKEN_REPORTER="${LAB_TOKEN_REPORTER:-lab-demo-token-reporter}"
LAB_SECRET_MARKER="${LAB_SECRET_MARKER:-LAB-DEMO-DOC-5R8K}"
export BASE_URL LAB_KEY_CATALOG LAB_TOKEN_READER LAB_TOKEN_WRITER LAB_TOKEN_REPORTER LAB_SECRET_MARKER

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 2
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-openapi-auth-default-lab" and d.get("seed")=="contract-v1" else 1)' 2>/dev/null; then
      ready_ok=1
      break
    fi
    echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
    exit 2
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 2
fi
echo "  ready"

if python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
KEY = os.environ["LAB_KEY_CATALOG"]
READER, WRITER = os.environ["LAB_TOKEN_READER"], os.environ["LAB_TOKEN_WRITER"]
REPORTER = os.environ["LAB_TOKEN_REPORTER"]
MARKER = os.environ["LAB_SECRET_MARKER"]
DOC = "/v1/documents/doc-002"
NEW_DOC = {"title": "検査用の文書（架空）", "body": "検査用の本文"}


def call(method, path, headers=None, payload=None):
    """(状態コード, 本文) を返す。つながらないときの状態コードは None。"""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            status, raw = r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read().decode("utf-8")
    except OSError as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def direct(method, path, headers=None, payload=None):
    """同じ要求を /v1/batch に入れて送り、中の要求の (状態コード, 本文) を返す。"""
    item = {"method": method, "path": path}
    if payload is not None:
        item["body"] = payload
    status, body = call("POST", "/v1/batch", headers, {"requests": [item]})
    try:
        one = body["results"][0]
        return one["status"], one["body"]
    except (TypeError, KeyError, IndexError):
        return None, f"batch answered HTTP {status}: {body}"


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def key(value):
    return {"X-Lab-Key": value}


def has_marker(body):
    return MARKER in json.dumps(body, ensure_ascii=False)


problems, errors = [], []


def check(ok, message, detail):
    print(f"  {'PASS' if ok else 'FAIL'}: {message}" + ("" if ok else f" ({detail})"))
    if not ok:
        problems.append(message)


print("=== [1] Normal behavior (valid credentials) ===")
st, b = call("GET", "/healthz")
check(st == 200, "the public health check answers without credentials", f"HTTP {st}")
for name, send in (("middleware", call), ("batch", direct)):
    st, b = send("GET", "/v1/catalog", key(KEY))
    check(st == 200 and "doc-002" in json.dumps(b), f"{name}: a valid API key can read the catalog", f"HTTP {st}")
    st, b = send("GET", DOC, bearer(READER))
    check(st == 200 and has_marker(b), f"{name}: the reader token can read the document", f"HTTP {st}")
    st, b = send("POST", "/v1/documents", bearer(WRITER), NEW_DOC)
    check(st == 201, f"{name}: the writer token can create a document", f"HTTP {st}")
st, b = call("GET", "/v1/reports/monthly", bearer(REPORTER))
check(st == 200 and has_marker(b), "the reporter token can read the monthly report", f"HTTP {st}")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")
for path, what in (("/v1/catalog", "the catalog"), (DOC, "the restricted document")):
    st, b = call("GET", path)
    if st is None:
        errors.append(f"GET {path}: {b}")
        continue
    leaked = has_marker(b) or "doc-002" in json.dumps(b)
    check(st in (401, 403) and not leaked, f"a request without credentials cannot read {what}", f"HTTP {st}, content_returned={leaked}")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と修正例・AI実測は Jusnity の会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit "$rc"
fi
