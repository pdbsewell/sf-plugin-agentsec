# summary

Re-render an HTML, JSON, table, or plain-English risk report from a saved monitor run directory.

# description

Reads manifest.json, coverage.json, incidents.ndjson, and evidence.ndjson from a prior `sf agentsec monitor scan --output-dir` run without re-reading raw telemetry exports or contacting Salesforce.

# examples

- <%= config.bin %> <%= command.id %> --run-dir .agentsec/monitor/run-01 --format html -f .agentsec/monitor/run-01/report.html
- <%= config.bin %> <%= command.id %> --run-dir .agentsec/monitor/run-01 --risk-report .agentsec/monitor-risk.md

# flags.run-dir.summary

Saved monitor run directory containing manifest.json, coverage.json, incidents.ndjson, and evidence.ndjson.

# flags.format.summary

Output format: table, json, or html.

# flags.output.summary

Optional file path to write HTML output when --format html is selected.

# flags.risk-report.summary

Write a plain-English reactive monitoring risk report (.md) from the saved run.
