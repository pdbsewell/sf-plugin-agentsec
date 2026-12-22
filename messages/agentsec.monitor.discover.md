# summary

Discover read-only Agentforce session tracing and EventLogFile telemetry capabilities in a Salesforce org.

# description

Probes Data Spaces, Agentforce Session Tracing DMOs (ssot__AiAgent*__dlm), and Salesforce EventLogFile schema/entitlements (Shield vs. free tier) without creating sessions or modifying org data, and reports which reactive monitor rules are unlocked.

# examples

- <%= config.bin %> <%= command.id %> -o my-sandbox
- <%= config.bin %> <%= command.id %> -o my-sandbox --json

# flags.dataspace.summary

Optional Data Cloud Data Space API name to probe (defaults to first visible Data Space).
