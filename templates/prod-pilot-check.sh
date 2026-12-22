#!/usr/bin/env bash
# Small, strictly read-only production pilot check for sf-plugin-agentsec.
#
# Safety guarantees:
# - Read-only SOQL/metadata queries only (never modifies Salesforce records or invokes an agent).
# - Tightly bounded by default: last 1 hour, max 10 sessions, traces only (no EventLogFile downloads).
# - Privacy-minimized output: zero raw customer messages, Salesforce IDs, or usernames written to disk.
#
# Usage:
#   ./prod-pilot-check.sh <org-alias>
#
# Optional environment overrides:
#   DATASPACE=GUS_360 SINCE=1h MAX_SESSIONS=10 OUT_DIR=./prod-pilot ./prod-pilot-check.sh <org-alias>

set -uo pipefail

ORG_ALIAS="${1:-}"
if [[ -z "$ORG_ALIAS" ]]; then
  echo "Usage: $0 <org-alias>" >&2
  echo "Example: $0 my-prod-org" >&2
  exit 2
fi

SINCE="${SINCE:-1h}"
MAX_SESSIONS="${MAX_SESSIONS:-10}"
DATASPACE="${DATASPACE:-}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${OUT_DIR:-./agentsec-prod-pilot-${STAMP}}"

DS_ARGS=()
if [[ -n "$DATASPACE" ]]; then
  DS_ARGS=(--dataspace "$DATASPACE")
fi

mkdir -p "$OUT_DIR"

echo "=== Step 1/3: Read-only telemetry capability discovery ($ORG_ALIAS) ==="
sf agentsec monitor discover -o "$ORG_ALIAS" "${DS_ARGS[@]}"
DISCOVER_RC=$?
if [[ $DISCOVER_RC -ne 0 ]]; then
  echo "Discovery failed (exit $DISCOVER_RC). Stopping before scan." >&2
  exit "$DISCOVER_RC"
fi

echo ""
echo "=== Step 2/3: Bounded historical session scan (since=$SINCE, max-sessions=$MAX_SESSIONS) ==="
sf agentsec monitor scan -o "$ORG_ALIAS" \
  "${DS_ARGS[@]}" \
  --since "$SINCE" \
  --sources traces \
  --max-sessions "$MAX_SESSIONS" \
  --fail-on-incomplete \
  --output-dir "$OUT_DIR/run" \
  --risk-report "$OUT_DIR/monitor-risk-report.md"
SCAN_RC=$?
if [[ $SCAN_RC -eq 2 ]]; then
  echo "Monitor scan failed with usage/fatal error (exit 2). If this org has multiple custom Data Spaces, re-run with DATASPACE=<name>." >&2
  exit 2
fi

echo ""
echo "=== Step 3/3: Read-only cross-agent & guest permission overlap check ==="
sf agentsec permissions -o "$ORG_ALIAS" \
  --risk-report "$OUT_DIR/permissions-risk-report.md"
PERM_RC=$?
if [[ $PERM_RC -eq 2 ]]; then
  echo "Permissions audit failed with usage/fatal error (exit 2)." >&2
  exit 2
fi

echo ""
echo "=== Pilot Check Complete (read-only) ==="
echo "  Monitor scan exit code : $SCAN_RC (0=clean, 1=alerts found, 3=incomplete coverage)"
echo "  Permissions exit code  : $PERM_RC (0=clean, 1=findings above fail-on)"
echo "  Plain-English monitor  : $OUT_DIR/monitor-risk-report.md"
echo "  HTML monitor report    : $OUT_DIR/run/report.html"
echo "  Permissions report     : $OUT_DIR/permissions-risk-report.md"
