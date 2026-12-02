#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND="${ROOT}/backend"
FRONTEND="${ROOT}/frontend"
VENV="${BACKEND}/.venv"

# This launcher is deliberately local-development-only, even when the
# parent shell has production deployment variables exported.
export UNWEB_ENV=development
unset UNWEB_AUTH_PROXY_SECRET UNWEB_REDIS_URL
API_PID=""
FRONTEND_PID=""

fail() {
  printf 'UnWeb: %s\n' "$*" >&2
  exit 1
}

need_command() {
  command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  for pid in "${API_PID}" "${FRONTEND_PID}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "${API_PID}" "${FRONTEND_PID}"; do
    if [[ -n "$pid" ]]; then
      wait "$pid" 2>/dev/null || true
    fi
  done
  exit "$status"
}

need_command python3
need_command node
need_command npm
need_command curl

python3 - <<'PY' || exit 1
import sys
if sys.version_info < (3, 11):
    raise SystemExit("UnWeb requires Python 3.11 or newer.")
PY

node - <<'JS' || exit 1
const [major, minor] = process.versions.node.split(".").map(Number);
const supported = (major === 20 && minor >= 19) || (major >= 22 && (major > 22 || minor >= 12));
if (!supported) {
  console.error(`UnWeb requires Node.js 20.19+ or 22.12+. Found ${process.versions.node}.`);
  process.exit(1);
}
JS

if [[ ! -x "${VENV}/bin/python" ]]; then
  python3 -m venv "${VENV}"
fi

printf '\n[1/3] Installing backend and CLI dependencies...\n'
"${VENV}/bin/python" -m pip install --disable-pip-version-check -e "${BACKEND}" -r "${BACKEND}/requirements-dev.txt"

if [[ ! -d "${FRONTEND}/node_modules" || "${FRONTEND}/package-lock.json" -nt "${FRONTEND}/node_modules/.package-lock.json" ]]; then
  printf '\n[2/3] Installing frontend dependencies...\n'
  (cd "${FRONTEND}" && npm ci)
else
  printf '\n[2/3] Frontend dependencies already match the lockfile.\n'
fi

printf '\n[3/3] Starting the UnWeb API and frontend...\n'
(
  cd "${BACKEND}"
  exec "${VENV}/bin/uvicorn" app.main:app --reload --host 127.0.0.1 --port 8000
) &
API_PID=$!

(
  cd "${FRONTEND}"
  exec npm run dev
) &
FRONTEND_PID=$!

trap cleanup EXIT INT TERM

ready=0
for _ in $(seq 1 45); do
  if ! kill -0 "$API_PID" 2>/dev/null; then
    fail "API process exited during startup. Check the API error above."
  fi
  if ! kill -0 "$FRONTEND_PID" 2>/dev/null; then
    fail "Frontend process exited during startup. Check the frontend error above."
  fi
  if curl --fail --silent http://127.0.0.1:8000/api/health/ready >/dev/null \
    && curl --fail --silent http://127.0.0.1:5173/ >/dev/null; then
    ready=1
    break
  fi
  sleep 1
done

if [[ "$ready" -ne 1 ]]; then
  fail "UnWeb did not become ready within 45 seconds. Check the API/frontend output above."
fi

cat <<'EOF'

UnWeb is running locally.

  Dashboard:  http://127.0.0.1:5173
  API docs:   http://127.0.0.1:8000/docs
  API health: http://127.0.0.1:8000/api/health/ready

Press Ctrl+C to stop both processes.
EOF

status=0
while true; do
  if ! kill -0 "$API_PID" 2>/dev/null; then
    set +e
    wait "$API_PID"
    status=$?
    set -e
    break
  fi
  if ! kill -0 "$FRONTEND_PID" 2>/dev/null; then
    set +e
    wait "$FRONTEND_PID"
    status=$?
    set -e
    break
  fi
  sleep 1
done
exit "$status"
