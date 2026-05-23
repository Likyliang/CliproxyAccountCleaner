#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

BASE_DIR="/home/lianghao/docker-projects/CliproxyAccountCleaner"
PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
SCRIPT_PATH="${BASE_DIR}/priority_sync.py"
LOG_DIR="${BASE_DIR}/logs"
DATA_DIR="${BASE_DIR}/data"
export CLIPROXY_DATA_DIR="${CLIPROXY_DATA_DIR:-${DATA_DIR}}"
export CLIPROXY_CREDENTIAL_DB_PATH="${CLIPROXY_CREDENTIAL_DB_PATH:-${CLIPROXY_DATA_DIR}/credential_state.db}"
LOCK_FILE="${DATA_DIR}/priority-sync-daily.lock"
LOG_FILE="${LOG_DIR}/priority-sync-daily.log"
PATROL_TIMEOUT_SECONDS="${PATROL_TIMEOUT_SECONDS:-10800}"
ENABLE_NON401="${ENABLE_NON401:-0}"
# The web service is bound on the Docker host bridge address, not loopback,
# when started by docker-compose with --host 172.21.0.1.  Keep this overridable
# so manual runs can still target a different CPA Manager endpoint.
CPAMANAGER_BASE="${CPAMANAGER_BASE:-http://172.21.0.1:8765}"

mkdir -p "${LOG_DIR}" "${DATA_DIR}"

exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
  printf '%s [priority-sync-daily] another run is in progress\n' "$(date '+%Y-%m-%d %H:%M:%S%z')" >> "${LOG_FILE}"
  exit 0
fi

ARGS=(
  "${SCRIPT_PATH}"
  workflow
  --cpamanager-base "${CPAMANAGER_BASE}"
  --patrol-timeout-seconds "${PATROL_TIMEOUT_SECONDS}"
  --notify
  --yes
)

if [[ "${ENABLE_NON401}" == "1" ]]; then
  ARGS+=(--enable-non401)
fi

{
  printf '%s [priority-sync-daily] start enable_non401=%s cpamanager_base=%s\n' "$(date '+%Y-%m-%d %H:%M:%S%z')" "${ENABLE_NON401}" "${CPAMANAGER_BASE}"
  "${PYTHON_BIN}" "${ARGS[@]}"
  printf '%s [priority-sync-daily] done\n' "$(date '+%Y-%m-%d %H:%M:%S%z')"
} >> "${LOG_FILE}" 2>&1
