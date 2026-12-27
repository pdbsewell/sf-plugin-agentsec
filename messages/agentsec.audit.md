# summary

Run deterministic static, formal (taint/FSM), and org-posture security audits on one or more Agentforce implementations.

# description

Audits Agentforce .agent bundles, backing Apex/Flows, cross-layer slot-binding taint, finite-state machine gate invariants, and (when --target-org is provided) live Salesforce running-user/guest permissions and channel exposure. When neither --authoring-bundle nor --agent-file is passed, all .agent files under --project-dir are auto-discovered and audited in one pass. Designed as a fast, zero-LLM CI/CD release gate.

# examples

- <%= config.bin %> <%= command.id %> --project-dir ./my-sfdx-project -o my-sandbox
- <%= config.bin %> <%= command.id %> --authoring-bundle Order_Helper --authoring-bundle Case_Assist
- <%= config.bin %> <%= command.id %> --all-bundles --project-dir ./my-sfdx-project --checks agent,apex,taint,fsm --format sarif
- <%= config.bin %> <%= command.id %> --agent-file force-app/main/default/aiAuthoringBundles/Order_Helper/Order_Helper.agent --fail-on high --output-dir .agentsec/pr

# flags.authoring-bundle.summary

Local Agent Script authoring bundle name under aiAuthoringBundles/ (repeatable; omit to auto-discover all bundles).

# flags.agent-file.summary

Explicit path to a .agent file (repeatable).

# flags.all-bundles.summary

Explicitly discover and audit all .agent families under --project-dir (default behavior when no bundle or file is specified; picks the highest version per family unless --all-versions is set).

# flags.all-versions.summary

Include every historical versioned bundle snapshot (e.g. Agent_1..Agent_65) instead of only the latest version per agent family.

# flags.include-tests.summary

Include @isTest Apex classes in static Apex security checks (skipped by default).

# flags.project-dir.summary

Salesforce DX project root directory (defaults to current working directory).

# flags.config.summary

Path to a .agentsecrc.yaml / .agentsecrc.json config file (auto-discovered in --project-dir if omitted).

# flags.apex-dir.summary

Directory containing Apex classes and Flow metadata (defaults to --project-dir).

# flags.checks.summary

Comma-separated audit layers to run: all, or any subset of agent,apex,taint,fsm,org,channels.

# flags.fail-on.summary

Minimum severity threshold that causes the release gate to exit with code 1.

# flags.fail-on-gaps.summary

Fail the release gate if any audit coverage gaps were recorded. The gate already fails without this flag when the org check can't check any agent user.

# flags.format.summary

Output format for console display: table, json, or sarif.

# flags.output-dir.summary

Directory where audit_results.json and audit.sarif artifacts are written.

# flags.emit-dyn-payloads.summary

Write synthesized DYN-AXJ conversational payloads for critical/high Apex findings to this YAML path.

# flags.risk-report.summary

Write a plain-English Markdown risk report explaining each vulnerability and why it is a risk if unaddressed.

# flags.remediation-prompt.summary

Write a self-contained Markdown (.md) prompt for a coding agent to remediate the findings and verify fixes.
