# summary

Scan exported Agentforce session traces and Salesforce EventLogFile CSVs offline for reactive attack patterns.

# description

Read-only offline reactive monitor that normalizes exported Agentforce Session Tracing (Data 360 STDM JSON), OTLP JSON, and Salesforce EventLogFile CSVs into privacy-minimized timelines, evaluates deterministic security rules (RT-EXPOSURE-001, RT-INJ-001, RT-RETRY-001, RT-ABUSE-001), and emits scoped HMAC-pseudonymized reports without persisting raw customer text or secrets.

# examples

- <%= config.bin %> <%= command.id %> --input ./sample-export --output-dir .agentsec/monitor/run-01
- <%= config.bin %> <%= command.id %> --input ./sample-export --agent Customer_Service --risk-report .agentsec/monitor-risk.md

# flags.input.summary

Path to an export directory or single JSON/CSV telemetry file.

# flags.output-dir.summary

Directory to write private monitor artifacts (manifest.json, coverage.json, incidents.ndjson, evidence.ndjson, report.html).

# flags.project-dir.summary

Salesforce DX project directory (used to load optional .agentsecrc.yaml policy).

# flags.config.summary

Explicit path to .agentsecrc.yaml / .json configuration file.

# flags.since.summary

Start of UTC window (ISO-8601 timestamp or relative duration such as 24h, 7d).

# flags.until.summary

Exclusive end of UTC window (ISO-8601 timestamp).

# flags.agent.summary

Filter session-scoped timelines to a specific agent API name (org-level EventLogFile events remain separate).

# flags.sources.summary

Comma-separated telemetry sources to process: traces, otel, events.

# flags.alert-on.summary

Minimum incident severity that sets exit code 1.

# flags.fail-on-incomplete.summary

Exit with code 3 when requested monitor coverage is incomplete.

# flags.risk-report.summary

Write a plain-English reactive monitoring risk report (.md) for stakeholders.

# flags.format.summary

Console output format: table, json, or html.
