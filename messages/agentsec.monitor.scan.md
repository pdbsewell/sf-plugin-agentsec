# summary

Scan offline exports or live Salesforce org telemetry for reactive Agentforce attack patterns.

# description

Read-only historical reactive monitor supporting both local exports (--input) and live authenticated Salesforce orgs (-o / --target-org with --since or --resume --state-dir). Normalizes Agentforce Session Tracing (STDM), OTLP JSON, and Salesforce EventLogFile CSVs into privacy-minimized timelines, evaluates deterministic security rules (RT-EXPOSURE-001, RT-INJ-001, RT-RETRY-001, RT-ABUSE-001), and emits scoped HMAC-pseudonymized reports without persisting raw customer text or secrets.

# examples

- <%= config.bin %> <%= command.id %> --input ./sample-export --output-dir .agentsec/monitor/run-01
- <%= config.bin %> <%= command.id %> -o my-sandbox --since 24h --sources traces,events --output-dir .agentsec/monitor/run-02
- <%= config.bin %> <%= command.id %> -o my-sandbox --resume --state-dir .agentsec/monitor/state

# flags.input.summary

Path to an offline export directory or single JSON/CSV telemetry file (mutually exclusive with -o / --target-org).

# flags.dataspace.summary

Data Cloud Data Space API name for live scans (defaults to default).

# flags.output-dir.summary

Directory to write private monitor artifacts (manifest.json, coverage.json, incidents.ndjson, evidence.ndjson, report.html).

# flags.state-dir.summary

Private directory storing resumable scan cursors and lock state for scheduled live scans.

# flags.resume.summary

Resume from the saved cursor in --state-dir (requires AGENTSEC_MONITOR_HMAC_KEY).

# flags.project-dir.summary

Salesforce DX project directory (used to load optional .agentsecrc.yaml policy).

# flags.config.summary

Explicit path to .agentsecrc.yaml / .json configuration file.

# flags.since.summary

Start of UTC window (ISO-8601 timestamp or relative duration such as 24h, 7d). Required for non-resumed live scans.

# flags.until.summary

Exclusive end of UTC window (ISO-8601 timestamp).

# flags.agent.summary

Filter session-scoped timelines to a specific agent API name (org-level EventLogFile events remain separate).

# flags.sources.summary

Comma-separated telemetry sources to process: traces, otel, events.

# flags.max-sessions.summary

Maximum number of historical sessions to fetch in one live scan (bounded budget).

# flags.max-event-bytes.summary

Maximum cumulative EventLogFile CSV bytes to download in one live scan.

# flags.alert-on.summary

Minimum incident severity that sets exit code 1.

# flags.fail-on-incomplete.summary

Exit with code 3 when requested monitor coverage is incomplete.

# flags.risk-report.summary

Write a plain-English reactive monitoring risk report (.md) for stakeholders.

# flags.format.summary

Console output format: table, json, or html.
