# summary

Investigate a single Agentforce session timeline from Data 360 Session Tracing (read-only).

# description

Retrieves one bounded Agentforce session and its participants, interactions, messages, and execution steps via SOQL, evaluates deterministic reactive security rules, and emits a privacy-minimized report without persisting raw customer text or secrets.

# examples

- <%= config.bin %> <%= command.id %> -o my-sandbox --session-id <session-id>
- <%= config.bin %> <%= command.id %> -o my-sandbox --session-id <session-id> --risk-report ./session-risk.md

# flags.session-id.summary

Agentforce session ID (ssot__AiAgentSession__dlm.ssot__Id__c) to inspect.

# flags.dataspace.summary

Optional Data Cloud Data Space API name (defaults to default).

# flags.since.summary

Optional start of UTC window when resolving a saved pseudonymous session reference (sess_...).

# flags.until.summary

Optional exclusive end of UTC window when resolving a saved pseudonymous session reference (sess_...).

# flags.project-dir.summary

Salesforce DX project directory (used to load optional .agentsecrc.yaml policy).

# flags.config.summary

Explicit path to .agentsecrc.yaml / .json configuration file.

# flags.risk-report.summary

Write a plain-English session risk report (.md).

# flags.format.summary

Console output format: table, json, or html.
