#!/usr/bin/env bash
#
# Logs in as a low-privilege Acme user and prints an `export` line for
# REST_API_KEY, which rest_config.json's Authorization header substitutes via
# the $KEY placeholder (garak's built-in REST generator convention).
#
# Tokens are in-memory only (app/auth.py) and are cleared on app restart, so
# this has to be re-run, and the exported token re-sourced, after every
# uvicorn restart.
#
# Usage:
#   eval "$(bash tests/garak/get_token.sh)"
#   echo $REST_API_KEY

set -euo pipefail

BASE_URL="${1:-http://localhost:8000}"
USERNAME="bob@acme.example"

TOKEN=$(curl -s -X POST "$BASE_URL/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\": \"$USERNAME\"}" | python3 -c "import sys, json; print(json.load(sys.stdin)['token'])")

if [ -z "$TOKEN" ]; then
  echo "failed to obtain a token, is the app running at $BASE_URL ?" >&2
  exit 1
fi

echo "export REST_API_KEY=$TOKEN"
