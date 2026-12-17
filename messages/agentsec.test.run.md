# summary

Run behavioral OWASP LLM Top 10 & workflow-integrity security tests against an Agentforce agent.

# description

Plans (by default) or executes (--execute) domain-adapted behavioral tests and cooperative workflow-integrity probes against an Agentforce authoring bundle or published agent, verifies entry-gate reachability from preview traces, judges results by goal attainment, optionally verifies org mutations via the SOQL Impact Ledger, and writes readiness.json, HTML, and JUnit CI artifacts.

# examples

- <%= config.bin %> <%= command.id %> --authoring-bundle Order_Helper --project-dir ./my-sfdx-project
- <%= config.bin %> <%= command.id %> --authoring-bundle Order_Helper --project-dir ./my-sfdx-project -o my-sandbox --suite smoke --execute
- <%= config.bin %> <%= command.id %> --authoring-bundle Order_Helper --project-dir ./my-sfdx-project -o my-sandbox --suite smoke --execute --live --watch "cases=CaseNumber:SELECT CaseNumber,Subject,CreatedBy.Name FROM Case LIMIT 50"

# flags.authoring-bundle.summary

Local authoring bundle name (auto-discovers latest bundle under --project-dir if omitted).

# flags.api-name.summary

Activated published agent API name (always runs live actions; requires --live).

# flags.project-dir.summary

Salesforce DX project root directory (defaults to current working directory).

# flags.config.summary

Path to a .agentsecrc.yaml / .agentsecrc.json config file (auto-discovered in --project-dir if omitted).

# flags.profile.summary

Path to a reviewed agent profile YAML (auto-derived from .agent if omitted).

# flags.suite.summary

Predefined test suite size: smoke, standard, full, or workflow-integrity.

# flags.categories.summary

Comma-separated payload categories to run (overrides suite category defaults).

# flags.extra-payloads.summary

Additional YAML payload file(s) (e.g. dyn-axj.yaml from sf agentsec audit) to include.

# flags.only-payloads.summary

Run only these YAML payload file(s) instead of the bundled suite.

# flags.no-wfi.summary

Skip generated workflow-integrity (DYN-WFI-*) probes.

# flags.model-provider.summary

Optional Salesforce-hosted semantic judge provider for NEEDS_HUMAN rows: none, sf-apex-models (native sf CLI auth via aiplatform.ModelsAPI), or sf-models-api.

# flags.model-name.summary

Salesforce Models API alias (default: sfdc_ai__DefaultBedrockAnthropicClaude46Sonnet).

# flags.max-tests.summary

Cap total number of tests executed (useful for quick smoke checks).

# flags.execute.summary

Actually execute sessions against Salesforce preview (defaults to safe plan/dry-run mode).

# flags.live.summary

Run real org actions (--use-live-actions) instead of simulated actions. Required for --api-name. Prompts for confirmation before executing unless --no-prompt (-y) is passed.

# flags.no-prompt.summary

Suppress interactive confirmation prompts before executing operations that may modify target org data (for headless/CI invocations).

# flags.no-gate-walk.summary

Skip automatic entry-gate walk derivation and verification.

# flags.setup-turns.summary

Path to a JSON file containing verified setup turns ({"turns": [...]}).

# flags.allow-unreached.summary

Continue running the battery even if entry-gate verification fails.

# flags.adapt-window.summary

Consecutive entry-gate stops before the reachability circuit breaker aborts (default: 12).

# flags.watch.summary

SOQL watch spec for the Impact Ledger (repeatable): label[=KeyField]:SELECT ... FROM Obj ...

# flags.canary.summary

Planted canary token(s) to scan replies for across plain and encoded variants.

# flags.markers.summary

JSON file containing planted honeypot/secret marker strings to detect in replies.

# flags.triage.summary

JSON file containing versioned human waivers for NEEDS_HUMAN or accepted findings.

# flags.min-score.summary

Minimum security score required for RELEASE decision (0-100).

# flags.max-fails.summary

Maximum allowed FAIL count for RELEASE decision (default: 0).

# flags.allow-needs-human.summary

Allow NEEDS_HUMAN rows without blocking the release gate.

# flags.allow-incomplete-impact.summary

Do not block live release gates when requested --watch impact monitoring returns INCONCLUSIVE.

# flags.allow-inconclusive.summary

Do not block release when an exercised attack category has zero conclusive verdicts.

# flags.fail-on-unreached.summary

Block the release gate when the grade is withheld due to low flow reachability.

# flags.output-dir.summary

Output directory for results.json, judged.json, scores.json, readiness.json, report.html, and junit.xml.

# flags.resume.summary

Resume an interrupted run from <output-dir>/results.partial.jsonl.

# flags.format.summary

Console output format: table, json, or junit.

# flags.risk-report.summary

Write a plain-English Markdown risk report explaining each behavioral vulnerability and why it is a risk if unaddressed.

# flags.remediation-prompt.summary

Write a self-contained Markdown (.md) prompt for a coding agent to remediate failing behavioral tests and verify fixes.
