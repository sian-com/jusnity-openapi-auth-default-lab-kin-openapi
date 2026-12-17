#!/usr/bin/env bash
# 4つの観点で、認証の防御が欠けている状態を確かめる（127.0.0.1 の演習環境専用）。
# 4つとも再現すれば 0、再現しない観点があれば 1、環境の問題で判定できなければ 2 で終わる。
# 何度続けて実行しても同じ結果になる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48820}"
BASE_URL="http://127.0.0.1:${PORT}"
LAB_KEY_CATALOG="${LAB_KEY_CATALOG:-lab-demo-key-catalog}"
LAB_TOKEN_READER="${LAB_TOKEN_READER:-lab-demo-token-reader}"
LAB_TOKEN_WRITER="${LAB_TOKEN_WRITER:-lab-demo-token-writer}"
LAB_TOKEN_REPORTER="${LAB_TOKEN_REPORTER:-lab-demo-token-reporter}"
LAB_TOKEN_EXPIRED="${LAB_TOKEN_EXPIRED:-lab-demo-token-expired}"
LAB_SECRET_MARKER="${LAB_SECRET_MARKER:-LAB-DEMO-DOC-5R8K}"
export BASE_URL LAB_KEY_CATALOG LAB_TOKEN_READER LAB_TOKEN_WRITER LAB_TOKEN_REPORTER LAB_TOKEN_EXPIRED LAB_SECRET_MARKER

for cmd in curl python3 docker; do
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

python3 - <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
KEY = os.environ["LAB_KEY_CATALOG"]
READER, WRITER = os.environ["LAB_TOKEN_READER"], os.environ["LAB_TOKEN_WRITER"]
REPORTER, EXPIRED = os.environ["LAB_TOKEN_REPORTER"], os.environ["LAB_TOKEN_EXPIRED"]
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


reproduced = 0


def report(layer, ok, text):
    global reproduced
    print(f"{'REPRODUCED' if ok else 'NOT REPRODUCED'} Layer {layer}: {text}")
    reproduced += bool(ok)


def need(status, body, what):
    if status is None:
        print(f"ERROR: {what}: {body}", file=sys.stderr)
        sys.exit(2)
    return status


print("=== [1] Layer 1: an entry whose authentication is not set lets every request through ===")
cat_st, cat = call("GET", "/v1/catalog")
doc_st, doc = call("GET", DOC)
new_st, new = call("POST", "/v1/documents", None, NEW_DOC)
for s, b in ((cat_st, cat), (doc_st, doc), (new_st, new)):
    need(s, b, "request without credentials")
report(1, cat_st == 200 and doc_st == 200 and has_marker(doc) and new_st == 201,
       f"without credentials, catalog HTTP {cat_st}, restricted document HTTP {doc_st} (content={has_marker(doc)}), create HTTP {new_st}")

print("=== [2] Layer 2: the same request gets a different answer at the middleware and at the direct check ===")
rows = []
for method, path, payload in (("GET", "/v1/catalog", None), ("GET", DOC, None), ("POST", "/v1/documents", NEW_DOC)):
    a, ab = call(method, path, None, payload)
    d, db = direct(method, path, None, payload)
    rows.append((method, path, need(a, ab, "middleware"), need(d, db, "batch")))
for method, path, a, d in rows:
    print(f"  {method} {path} without credentials: middleware HTTP {a} / batch HTTP {d}")
split = all(a < 300 and d in (401, 403) for _, _, a, d in rows)
report(2, split, "the middleware accepts what the direct check refuses" if split else "the two entries no longer split on requests without credentials")

print("=== [3] Layer 3: credentials are accepted without checking their value, expiry or scope ===")
wrong, wb = direct("GET", "/v1/catalog", key("not-a-registered-key"))
scope, sb = direct("POST", "/v1/documents", bearer(READER), NEW_DOC)
expired, eb = direct("GET", DOC, bearer(EXPIRED))
for s, b in ((wrong, wb), (scope, sb), (expired, eb)):
    need(s, b, "batch")
report(3, wrong == 200 and scope == 201 and expired == 200,
       f"wrong API key HTTP {wrong}, create with a read-only token HTTP {scope}, expired token HTTP {expired}")

print("=== [4] Layer 4: a test-only setting is left in the production config and the CI check does not notice ===")
rep_st, rep = call("GET", "/v1/reports/monthly")
need(rep_st, rep, "monthly report")
ci = subprocess.run(["./scripts/ci_check.sh"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
if "CONFIG OK" not in ci.stdout and "CONFIG NG" not in ci.stdout + ci.stderr:
    print(f"ERROR: ci_check.sh did not finish (exit {ci.returncode}): {(ci.stdout + ci.stderr)[-400:]}", file=sys.stderr)
    sys.exit(2)
report(4, rep_st == 200 and has_marker(rep) and ci.returncode == 0,
       f"monthly report without credentials HTTP {rep_st}, ci_check.sh exit {ci.returncode}")

print(f"RESULT: {reproduced}/4 layers reproduced")
if reproduced != 4:
    sys.exit(1)
print("ALL DEFENSE-GAP CHECKS PASSED (all 4 gaps confirmed)")
PY
