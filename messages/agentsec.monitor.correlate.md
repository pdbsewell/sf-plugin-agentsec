# summary

Correlate a saved reactive monitor run against static audit results and a versioned deployment manifest (offline).

# description

Matches saved reactive monitor incidents against static `audit_results.json` findings using a versioned deployment manifest (`org`, `agent`, `activeVersion`, validity interval, `sourceRevision`, `bundleDigest`, and `actionComponentMap`). Labels each link `verified_version`, `candidate`, or `unavailable`, surfaces static waiver context without suppressing runtime incidents, and writes a separate `correlation.json` file without mutating original monitor artifacts.

# examples

- Correlate a saved monitor run offline:

  <%= config.bin %> <%= command.id %> --run-dir .agentsec/monitor/run-01 --audit-dir .agentsec/audit --deployment ./deployment.json

# flags.run-dir.summary

Saved monitor run directory containing manifest.json, coverage.json, incidents.ndjson, and evidence.ndjson.

# flags.audit-dir.summary

Directory containing audit_results.json (or direct path to an audit_results.json file).

# flags.deployment.summary

Path to the versioned deployment manifest JSON file.

# flags.waivers.summary

Optional static waiver JSON file (shown for context only; static waivers never suppress runtime incidents).

# flags.output.summary

Output path for the separate correlation.json enrichment file (defaults to <run-dir>/correlation.json).
