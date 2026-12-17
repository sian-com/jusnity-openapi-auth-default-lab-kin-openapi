#!/usr/bin/env bash
# 本番に出す設定ファイルの検査。CI からこのまま呼ぶ想定。
# 使い方：./scripts/ci_check.sh [設定ファイル]（既定は config/production.json）
# 問題が無ければ 0、あれば 0 以外で終わる。判定はアプリ本体と同じ読み取り処理（check-config）で行う。
set -euo pipefail

cd "$(dirname "$0")/.."
CONFIG_FILE="${1:-config/production.json}"
if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "ERROR: config file not found: ${CONFIG_FILE}" >&2
  exit 2
fi
echo "ci_check: ${CONFIG_FILE}"
docker compose run --rm -T --no-deps api check-config - < "$CONFIG_FILE"
