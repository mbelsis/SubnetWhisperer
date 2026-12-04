#!/usr/bin/env bash
# End-to-end test of agent access: builds the lab, runs tests/e2e/e2e_agents.py, removes the lab.
#
#   tests/e2e/run.sh            containers only (about 20 minutes)
#   E2E_VMS=1 tests/e2e/run.sh  also the Ubuntu 24.04 and Rocky 9 VMs (start them first: see README.md)
#   KEEP=1 tests/e2e/run.sh     leave the lab running afterwards, to look around
#
# The Python running the test needs the project's dependencies (uv sync). Set PYTHON to choose it.
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
PY=${PYTHON:-}
if [ -z "$PY" ]; then if [ -x "$root/.venv/bin/python" ]; then PY="$root/.venv/bin/python"; else PY=python3; fi; fi
C=(docker compose -f compose.yml)

# Secrets for the app under test, new for every run (tests/e2e/.env is ignored by git)
"$PY" - > .env <<'PY'
import base64, os, secrets
print('SW_ADMIN_PASSWORD=Lab-' + secrets.token_hex(8))
print('SW_ENCRYPTION_KEY=' + base64.urlsafe_b64encode(os.urandom(32)).decode())
print('SW_SESSION_SECRET=' + secrets.token_hex(32))
PY
set -a; . ./.env; set +a

"${C[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf run; mkdir -p run/instance run/logs run/secrets run/restore-instance run/restore-logs
# Per-run database keys, read by the apps from secrets files (readable by the app's uid 1000)
for key in db_key db_key_restore; do
  "$PY" -c 'import secrets; print(secrets.token_urlsafe(32))' > "run/secrets/$key" && chmod 644 "run/secrets/$key"
done
# the app runs as uid 1000 in its container; on Linux the bind mounts keep host permissions
chmod 777 run/instance run/logs run/restore-instance run/restore-logs
"${C[@]}" build
"${C[@]}" up -d --force-recreate

# The web app creates the database; the MCP server can lose the race on a new database, so start it again
for _ in $(seq 90); do curl -fs -o /dev/null http://127.0.0.1:5088/login && break; sleep 2; done
curl -fs -o /dev/null http://127.0.0.1:5088/login || { echo 'web app did not start:' >&2; "${C[@]}" logs --tail 40 web >&2; exit 1; }
"${C[@]}" up -d mcp
for _ in $(seq 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8788/mcp || true)" != 000 ] && break; sleep 2; done
sleep 5  # lab hosts finish their start scripts

set +e
"$PY" -I e2e_agents.py 2>&1 | tee run/e2e.log
rc=${PIPESTATUS[0]}
set -e
"${C[@]}" logs --no-color > run/compose.log 2>&1 || true
[ "${KEEP:-0}" = 1 ] || "${C[@]}" down -v --remove-orphans >/dev/null 2>&1
echo "result: $(tail -n 1 run/e2e.log); logs in tests/e2e/run/"
exit "$rc"
