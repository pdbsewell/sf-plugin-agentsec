# summary

Run an org-wide defensive security posture sweep across every discovered Agentforce bundle.

# description

Audits every discovered .agent bundle family under --project-dir (AgentScript literal/guard checks, cross-layer taint, FSM invariants, Apex concurrency/idempotency/FLS/sharing checks, plus live org posture and cross-agent permission overlap auditing when --target-org is provided) and prints a consolidated per-agent security heatmap.

# examples

- <%= config.bin %> <%= command.id %> --project-dir ./my-sfdx-project -o my-sandbox
- <%= config.bin %> <%= command.id %> --project-dir ./my-sfdx-project --all-versions --output-dir .agentsec/sweep

# flags.project-dir.summary

Salesforce DX project root directory (defaults to current working directory).

# flags.config.summary

Path to a .agentsecrc.yaml / .agentsecrc.json config file (auto-discovered in --project-dir if omitted).

# flags.all-versions.summary

Include every historical bundle version instead of only the latest version per agent family.

# flags.include-tests.summary

Include @isTest Apex classes in static Apex scanning (skipped by default).

# flags.fail-on.summary

Minimum severity threshold that causes the sweep gate to exit with code 1.

# flags.fail-on-gaps.summary

Fail the sweep gate if any audit coverage gaps were recorded. The gate already fails without this flag when the org check can't check any agent user.

# flags.output-dir.summary

Optional output directory to write sweep_results.json and sweep.sarif.

# flags.risk-report.summary

Write a plain-English Markdown risk report explaining each vulnerability and why it is a risk if unaddressed.

# flags.remediation-prompt.summary

Write a self-contained Markdown (.md) prompt for a coding agent to remediate the findings and verify fixes.
