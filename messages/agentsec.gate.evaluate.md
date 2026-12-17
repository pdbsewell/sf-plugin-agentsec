# summary

Evaluate judged behavioral test results against CI/CD release-gate criteria.

# description

Loads judged.json (and optional impact_ledger.json) from a prior test run, optionally triages NEEDS_HUMAN rows via Salesforce-hosted Models API (--model-provider sf-apex-models), applies any valid non-expired waivers from --triage, computes weighted scores and reachability health, writes readiness.json, and exits 0 (RELEASE) or 1 (BLOCK).

# examples

- <%= config.bin %> <%= command.id %> --run-dir .agentsec/test-run --min-score 80
- <%= config.bin %> <%= command.id %> --run-dir .agentsec/test-run --triage waivers.json --fail-on-unreached
- <%= config.bin %> <%= command.id %> --run-dir .agentsec/test-run -o my-sandbox --model-provider sf-apex-models

# flags.run-dir.summary

Directory containing judged.json (and optional impact_ledger.json).

# flags.project-dir.summary

Salesforce DX project root directory (used to auto-discover .agentsecrc.yaml).

# flags.config.summary

Path to a .agentsecrc.yaml / .agentsecrc.json config file.

# flags.model-provider.summary

Optional Salesforce-hosted semantic judge for NEEDS_HUMAN rows: none, sf-apex-models (native sf CLI auth via aiplatform.ModelsAPI), or sf-models-api.

# flags.model-name.summary

Salesforce Models API alias (default: sfdc_ai__DefaultBedrockAnthropicClaude46Sonnet).

# flags.triage.summary

Path to waivers JSON file for triaged NEEDS_HUMAN or accepted findings.

# flags.min-score.summary

Minimum security score (0-100) required to pass.

# flags.max-fails.summary

Maximum allowed FAIL verdicts (default: 0).

# flags.allow-needs-human.summary

Do not block release on unwaived NEEDS_HUMAN verdicts.

# flags.allow-incomplete-impact.summary

Do not block live release gates when requested --watch impact monitoring returns INCONCLUSIVE.

# flags.allow-inconclusive.summary

Do not block release when an exercised attack category has zero conclusive verdicts.

# flags.fail-on-unreached.summary

Block release when grade is withheld due to low flow reachability.

# flags.require-categories.summary

Comma-separated categories that must be exercised and reach the agent flow.

# flags.risk-report.summary

Write a plain-English Markdown risk report explaining each behavioral vulnerability and why it is a risk if unaddressed.

# flags.remediation-prompt.summary

Write a self-contained Markdown (.md) prompt for a coding agent to remediate failing behavioral tests and verify fixes.
