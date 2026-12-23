#!/usr/bin/env bash
# Scheduled, strictly read-only reactive monitor runner for sf-plugin-agentsec.
# Intended for cron, launchd, or systemd timers using a dedicated, read-only Salesforce user.
#
# Required environment variables (load from a 0600 secret file or secret manager — never CLI args):
#   AGENTSEC_MONITOR_HMAC_KEY : persistent >=32-byte random secret for scoped HMAC pseudonyms
#
# Usage:
#   AGENTSEC_MONITOR_HMAC_KEY="$(cat /etc/agentsec/hmac.key)" \
#     ./monitor-scheduled.sh <org-alias>
#
# Optional environment overrides:
#   STATE_DIR        : private state directory (default: ~/.agentsec-monitor/state)
#   OUT_ROOT         : parent directory for per-run reports (default: ~/.agentsec-monitor/runs)
#   DATASPACE        : Data 360 Data Space name (omit to use org default)
#   INITIAL_SINCE    : initial lookback window for first run only (default: 24h)
#   SOURCES          : comma-separated sources (default: traces,events)
#   MAX_SESSIONS     : per-run session budget (default: 200)
#   MAX_EVENT_BYTES  : per-run EventLogFile byte cap (default: 20971520 = 20 MiB)
#   ALERT_ON         : minimum alert severity (default: high)
#   CONFIG_FILE      : absolute path to an .agentsecrc.yaml with custom `monitor:` thresholds.
#                      Without it, config is only found in the working directory of the cron/systemd job.
#                      Changing any threshold requires a new STATE_DIR; the old one can no longer resume.

set -euo pipefail
umask 077

ORG_ALIAS="${1:-}"
if [[ -z "$ORG_ALIAS" ]]; then
  echo "Usage: $0 <org-alias>" >&2
  exit 2
fi

if [[ -z "${AGENTSEC_MONITOR_HMAC_KEY:-}" ]]; then
  echo "Error: AGENTSEC_MONITOR_HMAC_KEY must be set in the environment." >&2
  exit 2
fi

STATE_DIR="${STATE_DIR:-$HOME/.agentsec-monitor/state}"
OUT_ROOT="${OUT_ROOT:-$HOME/.agentsec-monitor/runs}"
INITIAL_SINCE="${INITIAL_SINCE:-24h}"
SOURCES="${SOURCES:-traces,events}"
MAX_SESSIONS="${MAX_SESSIONS:-200}"
MAX_EVENT_BYTES="${MAX_EVENT_BYTES:-20971520}"
ALERT_ON="${ALERT_ON:-high}"
DATASPACE="${DATASPACE:-}"
CONFIG_FILE="${CONFIG_FILE:-}"

if [[ -n "$CONFIG_FILE" && ! -f "$CONFIG_FILE" ]]; then
  echo "Error: CONFIG_FILE ($CONFIG_FILE) does not exist or is not a file." >&2
  exit 2
fi

# Ensure private state and output parent directories exist; fail closed on any setup error.
if [[ ! -d "$STATE_DIR" ]]; then
  mkdir -p -m 700 "$STATE_DIR"
fi
if [[ ! -d "$OUT_ROOT" ]]; then
  mkdir -p -m 700 "$OUT_ROOT"
fi
if [[ ! -w "$STATE_DIR" || ! -w "$OUT_ROOT" ]]; then
  echo "Error: STATE_DIR ($STATE_DIR) and OUT_ROOT ($OUT_ROOT) must be writable." >&2
  exit 2
fi

# Collision-resistant leaf directory (do not pre-create so monitor scan publishes atomically)
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RAND_HEX="$(printf '%04x' "$RANDOM")"
RUN_DIR="${OUT_ROOT}/run-${STAMP}-$$-${RAND_HEX}"

COMMON_ARGS=(
  -o "$ORG_ALIAS"
  --sources "$SOURCES"
  --state-dir "$STATE_DIR"
  --max-sessions "$MAX_SESSIONS"
  --max-event-bytes "$MAX_EVENT_BYTES"
  --alert-on "$ALERT_ON"
  --fail-on-incomplete
  --output-dir "$RUN_DIR"
  --risk-report "${RUN_DIR}/risk-report.md"
)

if [[ -n "$DATASPACE" ]]; then
  COMMON_ARGS+=(--dataspace "$DATASPACE")
fi

if [[ -n "$CONFIG_FILE" ]]; then
  COMMON_ARGS+=(--config "$CONFIG_FILE")
fi

# Resume if a compatible state checkpoint already exists; otherwise start a bounded initial scan.
set +e
if [[ -f "${STATE_DIR}/state.json" ]]; then
  sf agentsec monitor scan --resume "${COMMON_ARGS[@]}"
  RC=$?
else
  sf agentsec monitor scan --since "$INITIAL_SINCE" "${COMMON_ARGS[@]}"
  RC=$?
fi
set -e

# Exit code precedence: 2 (fatal/config) > 3 (incomplete coverage) > 1 (alert threshold reached) > 0 (clean)
# Verify a valid run manifest was published before classifying exit 1 as a security alert.
case "$RC" in
  0)
    echo "Monitor scan complete (no alerts at or above ${ALERT_ON}). Report: ${RUN_DIR}/risk-report.md"
    ;;
  1)
    if [[ -f "${RUN_DIR}/manifest.json" ]]; then
      echo "Monitor scan complete: alerts reached '${ALERT_ON}'. Review: ${RUN_DIR}/risk-report.md" >&2
    else
      echo "Monitor CLI failed with exit 1 before publishing a run manifest (operational/CLI startup failure)." >&2
      exit 2
    fi
    ;;
  3)
    # Exit 3 outranks exit 1, and a scan up to "now" is always incomplete because recent telemetry may be
    # unpublished, so say explicitly when the scan also raised an alert.
    if grep -q '"alertThresholdReached": *true' "${RUN_DIR}/manifest.json" 2>/dev/null; then
      echo "ALERT: monitor scan reached '${ALERT_ON}' (coverage is also incomplete). Review: ${RUN_DIR}/risk-report.md" >&2
    fi
    echo "Monitor scan incomplete (recent telemetry may be unpublished, or a coverage gap or budget cap was reached). Review: ${RUN_DIR}/coverage.json" >&2
    ;;
  *)
    echo "Monitor scan failed (exit ${RC}). Check permissions, state compatibility, or lock status." >&2
    ;;
esac

exit "$RC"
