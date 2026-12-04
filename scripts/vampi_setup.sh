#!/usr/bin/env bash
# Start a disposable loopback VAmPI for `aegis bac verify --target benchmarks/taint/targets/vampi-v1.json` (plan §11.5).
#
#   eval "$(scripts/vampi_setup.sh start <vampi-checkout> <1|0> [port])"   # exports AEGIS_VAMPI_ALICE / _BOB
#   scripts/vampi_setup.sh stop
#
# The checkout must be at the pinned commit f16052d (benchmarks/repositories-v1.json). It is copied to a fresh
# state directory so every start has an empty database. Logs and the PID go to $AEGIS_VAMPI_STATE.
set -euo pipefail

PINNED=f16052dce83f05847133ec98f01c5193a41de7d8
STATE=${AEGIS_VAMPI_STATE:-$HOME/.cache/aegis-vampi}
VENV=${AEGIS_VAMPI_VENV:-$HOME/.cache/aegis-vampi-venv}
PYTHON=${AEGIS_VAMPI_PYTHON:-python3.12}

stop() {
  if [ -f "$STATE/vampi.pid" ]; then
    kill "$(cat "$STATE/vampi.pid")" 2>/dev/null || true
    rm -f "$STATE/vampi.pid"
  fi
}

case "${1:-}" in
  stop) stop; exit 0 ;;
  start) ;;
  *) echo "usage: $0 start <vampi-checkout> <1|0> [port] | stop" >&2; exit 2 ;;
esac

SOURCE=${2:?vampi checkout}
MODE=${3:?vulnerable flag 1 or 0}
PORT=${4:-5002}
[ "$MODE" = 0 ] || [ "$MODE" = 1 ] || { echo "mode must be 1 or 0" >&2; exit 2; }
[ "$(git -C "$SOURCE" rev-parse HEAD)" = "$PINNED" ] || { echo "VAmPI checkout is not at $PINNED" >&2; exit 2; }

stop
rm -rf "$STATE/vampi"
mkdir -p "$STATE/vampi"
git -C "$SOURCE" archive "$PINNED" | tar -x -C "$STATE/vampi"

if [ ! -x "$VENV/bin/python" ]; then
  "$PYTHON" -m venv "$VENV"
  "$VENV/bin/pip" install --quiet -r "$STATE/vampi/requirements.txt" >&2
fi

cd "$STATE/vampi"
vulnerable=$MODE tokentimetolive=3600 nohup "$VENV/bin/python" -c \
  "from config import vuln_app; vuln_app.run(host='127.0.0.1', port=$PORT)" </dev/null >"$STATE/vampi.log" 2>&1 &
echo $! >"$STATE/vampi.pid"
cd - >/dev/null

BASE="http://127.0.0.1:$PORT"
for _ in $(seq 60); do
  curl -fsS "$BASE/" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS "$BASE/createdb" >/dev/null

token() {
  curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"$1\",\"password\":\"$1-pass\",\"email\":\"$1@example.com\"}" \
    "$BASE/users/v1/register" >/dev/null
  curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"$1\",\"password\":\"$1-pass\"}" "$BASE/users/v1/login" \
    | "$VENV/bin/python" -c 'import json, sys; print(json.load(sys.stdin)["auth_token"])'
}
ALICE=$(token aegis-alice)
BOB=$(token aegis-bob)
curl -fsS -H 'Content-Type: application/json' -H "Authorization: Bearer $ALICE" \
  -d '{"book_title":"aegis-alice-book","secret":"aegis-alice-secret-value"}' "$BASE/books/v1" >/dev/null

echo "export AEGIS_VAMPI_ALICE='Bearer $ALICE'"
echo "export AEGIS_VAMPI_BOB='Bearer $BOB'"
echo "VAmPI vulnerable=$MODE on $BASE (pid $(cat "$STATE/vampi.pid"))" >&2
