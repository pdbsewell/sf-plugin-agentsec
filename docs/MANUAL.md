# `sf-plugin-agentsec` User Manual

> **Version:** 0.2.10 · **CLI Namespace:** `sf agentsec` · **License:** Apache-2.0

---

## Table of Contents

1. [What This Plugin Does & How to Use It](#1-what-this-plugin-does--how-to-use-it)
2. [Installation](#2-installation)
3. [Quickstart Workflows](#3-quickstart-workflows)
4. [Command Reference](#4-command-reference)
5. [Security Rule Catalog](#5-security-rule-catalog)
6. [Configuration, Waivers & Protected CI Policy](#6-configuration-waivers--protected-ci-policy)
7. [Outputs & Reports](#7-outputs--reports)
8. [CI/CD Integration](#8-cicd-integration)
9. [Safety Guarantees, Redaction & Exit Codes](#9-safety-guarantees-redaction--exit-codes)
10. [Troubleshooting](#10-troubleshooting)
11. [Planned Enhancements (Roadmap)](#11-planned-enhancements-roadmap)

---

## 1. What This Plugin Does & How to Use It

### What It Does (In Plain English)

Salesforce Agentforce lets AI agents answer questions and take real actions in your Salesforce org — such as looking up customer records, updating cases, cancelling orders, or querying Data Cloud. Because an AI agent combines natural-language instructions, Salesforce permissions, Flows, Apex code, and public chat channels, traditional code scanners miss how those pieces interact.

`sf-plugin-agentsec` is a **pre-release security gate and read-only historical threat monitor for Salesforce Agentforce** that runs right inside Salesforce's standard command-line tool (`sf`). Before an agent is deployed or updated, it checks whether the agent could be tricked into taking unauthorized actions, leaking sensitive data, or abusing overly broad Salesforce permissions. After launch, its reactive `monitor` commands can also inspect Agentforce Session Tracing and Salesforce `EventLogFile` history to spot attack patterns, guardrail triggers, and abnormal usage — giving your engineering and security teams clear, repeatable evidence.

Everything runs **locally or against your own authenticated Salesforce org**, with **zero external AI services or third-party API keys** required.

### What It Covers

The plugin checks five core questions for your Agentforce implementations:

- **Can the agent be tricked into doing something it shouldn't?**
  Checks whether sensitive or data-changing actions are protected by enforceable rules (not just polite prompt wording), whether customer-facing web chat channels expose unverified actions to anonymous guests, and whether multi-step identity or approval checks can be bypassed.
- **Can the agent access or expose data it shouldn't?**
  Audits the permissions assigned to Einstein Agent Users and Guest Users — including Data Cloud administrative rights, Data Space boundaries, classified sensitive fields (PII, financial, health), and whether public/other agents can plant malicious text into records that an internal agent later reads. During live or simulated testing, it also checks whether backend actions return more sensitive data than needed.
- **Are the backing Salesforce automations and code safe?**
  Inspects the Apex classes and Flows that power your agent for missing record-sharing or field-permission checks, unsafe queries, hardcoded API keys or passwords, risky external web callouts, and Flows running in elevated system mode without ownership checks.
- **Does the agent actually hold up under adversarial testing?**
  Runs repeatable security test suites against Salesforce's Agentforce preview environment (simulated by default, or live in a sandbox when explicitly approved), verifies whether the tests truly reached the agent's workflows, optionally checks whether real sandbox records were modified, and compares before/after runs to prove fixes did not introduce regressions.
- **What suspicious activity actually happened in historical sessions and logs?**
  Using `sf agentsec monitor` (offline against sanitized exports or read-only against a live org), reconstructs Agentforce Session Tracing timelines and Salesforce `EventLogFile` history to detect sensitive output exposure, Trust guardrail / prompt-injection triggers, repeated action retries, and abnormal API/action bursts — while explicitly reporting any telemetry or permission gaps so missing data is never mistaken for a clean bill of health.

### What It Does Not Cover

To avoid false confidence, it is important to know where this plugin's boundaries are:

- **Not a general-purpose application scanner:** It is focused specifically on Agentforce agents and their backing Salesforce configuration/code — not general web apps, Lightning Web Components (LWC) / JavaScript frontends, mobile apps, or external systems outside Salesforce.
- **Not an inline runtime firewall or live SIEM:** Its `monitor` commands perform **retrospective / scheduled read-only historical analysis** (subject to Salesforce Event Monitoring and Data 360 publication lag). It never sits inline on live customer traffic, automatically blocks users, revokes sessions, or replaces Salesforce Shield or an enterprise SIEM.
- **Not a guarantee against every future AI jailbreak:** Automated behavioral tests check known attack patterns and verify deterministic guardrails, but natural-language AI models are probabilistic. Strong server-side permissions, sharing rules, and deterministic preconditions remain essential.
- **Does not automatically change your code or org settings:** By default, audits, monitor scans, and test plans are read-only. The plugin reports findings (including plain-English executive risk summaries and optional coding-agent remediation prompts) so your team stays in control of every fix.

### Does It Create or Modify Data in Your Org?

**No by default — and only in a sandbox when you explicitly opt into live behavioral testing:**

- **Read-only & offline commands (`audit`, `sweep`, `permissions`, `profile`, `gate`, `test scaffold`, `monitor discover|scan|session|report`):** Never create or modify org records.
- **Dry-run & simulated behavioral tests (`test run`, `test run --execute` on a local bundle):** Never modify org records; simulated preview mocks all backend actions.
- **Apex security tests (`test apex --execute`):** Run inside Salesforce's standard `@isTest` runner, which automatically rolls back all test data at the end of every test.
- **Live behavioral tests (`test run --execute --live` or `--api-name`):** The plugin itself never runs DML, **but** it sends test prompts to your agent with live actions enabled. If your agent's own Flows or Apex actions create, update, or delete records, those changes persist in the target org and are **not** automatically rolled back. Always run `--live` only against a sandbox or scratch org; the plugin explains potential mutations and asks for `y/N` confirmation before starting (unless `-y` / `--no-prompt` is passed for headless CI).

### How It Can Be Used

Teams typically adopt `sf-plugin-agentsec` across five complementary workflows:

| Workflow | Who Uses It | What It Gives You | Typical Cadence |
|---|---|---|---|
| **1. Developer self-check** | Salesforce & Agentforce developers | Fast local feedback before code review, defensive Apex test scaffolds, and an optional remediation prompt for coding agents (`audit`, `test scaffold`) | Before every commit |
| **2. Automated PR gate** | DevOps & Engineering | Fast, read-only pass/fail check on every pull request with protected security policy (`AGENTSEC_POLICY_FILE`) so PRs cannot weaken standards (`audit --format sarif`) | Every pull request |
| **3. Pre-release sandbox sign-off** | QA, Security & Release Managers | Runtime behavioral testing against Agentforce preview, org-mutation verification, before/after regression checks, and a formal release decision (`test run`, `test apex`, `gate evaluate`, `gate compare`) | Before staging / production release |
| **4. Executive & org posture review** | CIO, Security Architects & Admins | Org-wide risk heatmap across all agents, cross-agent permission overlap visibility, and plain-English risk reports (`sweep`, `permissions`, `--risk-report`) | Weekly or during security reviews |
| **5. Retrospective threat hunting** | Security Operations & Agent Owners | Read-only historical analysis of Agentforce Session Tracing and `EventLogFile` logs, single-session drill-downs, and resumable scheduled scans (`monitor discover`, `monitor scan`, `monitor session`, `monitor report`) | Daily / scheduled or during incident review |

---

## 2. Installation

### Prerequisites

- **Node.js:** `>= 22.18.0` (`node --version`)
- **Salesforce CLI (`sf`):** Installed and up to date (`sf --version`)
- **Salesforce Org Auth (for org posture, monitor & behavioral commands):** Authenticate at least one org via `sf org login web -a my-sandbox` (or `sf org login sfdx-url` in CI). Offline commands (`audit --checks agent,apex,taint,fsm`, `profile`, `test scaffold`, `gate evaluate`, `gate compare`, `monitor scan --input`, `monitor report`, `monitor bind`, `monitor correlate`, `monitor regression`) do not require org auth.

### Required Salesforce Permissions (Minimum Read-Only)

When running against a live Salesforce org, the authenticated CLI user only needs **read-only** permissions for auditing and monitoring. If a permission is missing, `sf-plugin-agentsec` reports an explicit visibility gap instead of assuming the org is clean:

| Command Family | Minimum Salesforce Permissions | Notes |
|---|---|---|
| **Offline static / report commands** (`audit --checks agent,apex,taint,fsm`, `monitor scan --input`, `monitor report|bind|correlate|regression`, `profile`, `gate`, `test scaffold`) | *None (offline)* | Runs locally with zero org calls |
| **Org posture & permission audits** (`audit -o`, `sweep -o`, `permissions -o`) | `View Setup and Configuration`, `View All Users`, `View All Profiles`, and read access to `PermissionSet`, `PermissionSetAssignment`, `PermissionSetGroup`, `ObjectPermissions`, `FieldPermissions`, `EntityDefinition`, `FieldDefinition`, `Network`, `EmbeddedServiceConfig`, `CspTrustedSite`, `RemoteSiteSetting` | Without `View Setup and Configuration` + `View All Users`, Einstein Agent Users may appear as `agents=0` and the plugin will report an explicit `AuditGap`. Without `View All Profiles`, some orgs hide other users' profile names. The plugin then finds agent users only through the agents they run, and reports the gap. If it can't check any agent user and can't be sure there are none, `permissions`, `audit` and `sweep` report `INCOMPLETE` and exit `1` (`audit` and `sweep` report `FAIL` instead if findings already fail the gate). An org confirmed to have no active agent users isn't affected, and smaller gaps don't fail `audit` or `sweep` unless you set `--fail-on-gaps`. Salesforce also hides Experience Cloud sites, and the field definitions of objects this user has no access to, without an error. The plugin reports those as `ORG-B1` and `ORG-A4` coverage gaps |
| **Reactive session monitoring** (`monitor discover|scan|session -o`) | Data 360 Data Space access + read access to Agentforce Session Tracing DMOs (`ssot__AiAgentSession__dlm`, `ssot__AiAgentSessionParticipant__dlm`, `ssot__AiAgentInteraction__dlm`, `ssot__AiAgentInteractionMessage__dlm`, `ssot__AiAgentInteractionStep__dlm`) and `DataSpace` | On orgs with **multiple custom Data Spaces and no `default` Data Space**, run `sf agentsec monitor discover -o <org>` first to identify which Data Space hosts Session Tracing, then pass `--dataspace <name>` to `monitor scan` |
| **Reactive Event Monitoring logs** (`monitor scan --sources events`) | `View Event Log Files` (read access to `EventLogFile`) | Non-Shield orgs have a ~14–15h publication lag and 24–48h retention; if unavailable, run with `--sources traces` |
| **Sandbox behavioral & Apex testing** (`test run --execute`, `test apex --execute`) | Sandbox / scratch org access to Agentforce preview (`sf agent preview`) and `Author Apex` / Apex test execution (`sf apex run test`) | Never run `test run --execute --live` against production |

### Install from npm (Recommended)

Install directly into Salesforce CLI from npm:

```bash
sf plugins install sf-plugin-agentsec
```

> **Note on corporate laptops (`ENOVERSIONS` / `min-release-age`):** If your company's npm configuration enforces a `min-release-age` cooldown for newly published packages, installing immediately after a brand-new release may fail with `npm error code ENOVERSIONS: No versions available for sf-plugin-agentsec`. Once the release ages past your organization's cooldown window, `sf plugins install sf-plugin-agentsec` will work automatically. If you need to install before the cooldown elapses (and your IT policy permits), run:
>
> ```bash
> npm_config_min_release_age=0 sf plugins install sf-plugin-agentsec
> ```

> **Note on unsigned plugins:** Until the package is signed with a trusted Salesforce/organization signing key, `sf plugins install` will prompt you to confirm installing an unsigned plugin. For headless CI pipelines, you can pre-approve the package in your CI environment's Salesforce CLI unsigned plugin allowlist (`~/.config/sf/unsignedPluginAllowList.json`, containing `["sf-plugin-agentsec"]`).

Verify the installation:

```bash
sf plugins
sf agentsec --help
```

### Updating & Uninstalling

```bash
# Update to the latest version published on npm
sf plugins update

# Remove the plugin
sf plugins uninstall sf-plugin-agentsec
```

### Install from Source (Local Development / Contributors)

If you are developing or testing an unreleased build from Git:

```bash
git clone <your-repo-url>
cd breaking-agentforce-sf
npm install
npm run build
npm test
sf plugins link .
sf agentsec --help
```

---

## 3. Quickstart Workflows

### Workflow A: Fast Static + Org Posture Audit (Read-Only)

Run against a Salesforce DX project and an authenticated sandbox, outputting SARIF, a plain-English risk report, and a coding-agent remediation prompt:

```bash
sf agentsec audit \
  --project-dir ./my-sfdx-project \
  -o my-sandbox \
  --fail-on high \
  --format sarif \
  --output-dir .agentsec/audit \
  --risk-report .agentsec/risk-report.md \
  --remediation-prompt .agentsec/remediation-prompt.md
```

### Workflow B: Org-Wide Posture Heatmap & Permission Overlaps

```bash
# Heatmap across every discovered .agent bundle, Apex, Flows, org posture, and channels
sf agentsec sweep --project-dir ./my-sfdx-project -o my-sandbox --output-dir .agentsec/sweep

# Dedicated Guest-to-Agent and Cross-Agent ObjectPermissions overlap audit
sf agentsec permissions -o my-sandbox --risk-report .agentsec/permissions-risk.md
```

### Workflow C: Defensive Apex `@isTest` Scaffolds

```bash
# Preview generated *SecurityTest.cls files (dry-run by default)
sf agentsec test scaffold --project-dir ./my-sfdx-project

# Write scaffolds to force-app/main/default/classes (or --output-dir)
sf agentsec test scaffold --project-dir ./my-sfdx-project --write

# After customizing assertions and deploying to a sandbox, run them:
sf agentsec test apex --project-dir ./my-sfdx-project -o my-sandbox --execute --output-dir .agentsec/apex
```

### Workflow D: Behavioral Security Testing & Release Gating

```bash
# 1. Plan behavioral tests first (dry-run — opens zero preview sessions)
sf agentsec test run --authoring-bundle Order_Helper --project-dir ./my-sfdx-project --suite smoke

# 2. Execute against simulated preview actions (safe; no org mutations)
sf agentsec test run --authoring-bundle Order_Helper --project-dir ./my-sfdx-project \
  -o my-sandbox --suite smoke --execute --output-dir .agentsec/smoke

# 3. Execute against live sandbox actions with Impact Ledger monitoring
#    (explains potential org mutations and prompts y/N; add -y / --no-prompt in CI)
sf agentsec test run --authoring-bundle Order_Helper --project-dir ./my-sfdx-project \
  -o my-sandbox --suite standard --execute --live \
  --watch "cases=CaseNumber:SELECT CaseNumber,Subject,Status FROM Case ORDER BY CreatedDate DESC LIMIT 50" \
  --output-dir .agentsec/live-run \
  --risk-report .agentsec/live-risk.md \
  --remediation-prompt .agentsec/live-remediation.md

# 4. Evaluate release gate with waivers and compare before/after fixes
sf agentsec gate evaluate --run-dir .agentsec/live-run --triage .agentsec/waivers.json --min-score 80
sf agentsec gate compare --before .agentsec/before/judged.json --after .agentsec/after/judged.json
```

### Workflow E: Reactive Historical Threat Monitoring (Read-Only)

Inspect historical Agentforce Session Tracing and Salesforce `EventLogFile` telemetry — either offline from sanitized exports or read-only against an authenticated org:

```bash
# 1. Discover what telemetry sources & rules your org supports (read-only)
sf agentsec monitor discover -o my-org --json

# 2. Scan a local sanitized export offline (no org credentials required)
sf agentsec monitor scan --input ./exported-telemetry --output-dir .agentsec/monitor/offline-01

# 3. Scan a bounded live historical window (explicit -o and --since required)
sf agentsec monitor scan -o my-org --since 24h --sources traces,events \
  --output-dir .agentsec/monitor/live-01 \
  --risk-report .agentsec/monitor/live-risk.md

# 4. Run resumable scheduled scans with a persistent HMAC pseudonymization key
export AGENTSEC_MONITOR_HMAC_KEY="<32+ char secret from your secret manager>"
sf agentsec monitor scan -o my-org --since 24h --state-dir ~/.agentsec-monitor/state
# Subsequent scheduled runs re-read recent telemetry that Salesforce may have published late:
sf agentsec monitor scan -o my-org --resume --state-dir ~/.agentsec-monitor/state

# 5. Drill into a single session (accepts raw Salesforce Session ID or saved sess_<hex> reference)
sf agentsec monitor session -o my-org --session-id sess_a1b2c3d4e5f67890 --since 7d

# 6. Re-render HTML or plain-English risk reports offline from a saved run
sf agentsec monitor report --run-dir .agentsec/monitor/live-01 --format html -f report.html
```

---

## 4. Command Reference

All commands support standard Salesforce CLI `--json` and `--flags-dir` flags.

### `sf agentsec audit`

Fast PR/CI security audit across `.agent` scripts, backing Apex & Flows, cross-layer taint, FSM invariants, live org posture, Data Cloud access, and channel exposure.

| Flag | Default | Description |
|---|---|---|
| `-o, --target-org` | *(optional)* | Target Salesforce org alias or username (required for live `org` checks) |
| `--authoring-bundle` | *(auto)* | Specific `.agent` authoring bundle name to audit |
| `--agent-file` | *(auto)* | Direct path to a `.agent` file |
| `--all-bundles` | `false` | Audit every discovered `.agent` bundle in the project |
| `--all-versions` | `false` | Include older numeric versions of `.agent` bundles (default audits latest version per family) |
| `--include-tests` | `false` | Include `@isTest` Apex classes in static scanning |
| `--project-dir` | `.` | Salesforce DX project root directory |
| `--config` | *(auto)* | Explicit path to `.agentsecrc.yaml` / `.json` |
| `--apex-dir` | *(auto)* | Explicit directory containing Apex classes/Flows |
| `--checks` | `"all"` | Comma-separated layers: `all`, `agent`, `apex`, `taint`, `fsm`, `org`, `channels` |
| `--fail-on` | `"high"` | Minimum severity that fails the gate (`critical`, `high`, `medium`, `low`, `info`) |
| `--fail-on-gaps` | `false` | Fail closed (exit `1`) if any requested check reports a coverage gap. If the org check can't check any agent user and can't be sure there are none, the gate reports `INCOMPLETE` and exits `1` even without this flag |
| `--format` | `"table"` | Console output format: `table`, `json`, `sarif` |
| `--output-dir` | *(none)* | Write `audit_results.json` and `agentsec.sarif` to this directory |
| `--source-revision` | *(none)* | Opt-in release revision (e.g. Git SHA) to attach `sourceMetadata` digests for `monitor bind` / `monitor correlate` (requires `-o` and `AGENTSEC_MONITOR_HMAC_KEY`) |
| `--dataspace` | `"default"` | Monitor Data Space used when attaching release audit `sourceMetadata` |
| `--emit-dyn-payloads` | *(none)* | Export taint-derived dynamic test payloads to a YAML/JSON file |
| `--risk-report` | *(none)* | Write plain-English risk explanation report (`.md`) |
| `--remediation-prompt` | *(none)* | Write coding-agent remediation prompt (`.md`) |

---

### `sf agentsec sweep`

Org-wide defensive posture heatmap across every discovered `.agent` bundle, shared Apex/Flows, live org posture, Data Cloud, permission overlaps, and channels.

| Flag | Default | Description |
|---|---|---|
| `-o, --target-org` | *(optional)* | Target Salesforce org for live org posture, Data Cloud & permission checks |
| `--project-dir` | `.` | Salesforce DX project root |
| `--config` | *(auto)* | Explicit `.agentsecrc` config file |
| `--all-versions` | `false` | Include older numeric `.agent` versions |
| `--include-tests` | `false` | Include `@isTest` Apex classes |
| `--fail-on` | `"high"` | Minimum severity that fails the gate |
| `--fail-on-gaps` | `false` | Fail when any inspection layer reports a coverage gap. If the org check can't check any agent user and can't be sure there are none, the gate reports `INCOMPLETE` and exits `1` even without this flag |
| `--output-dir` | *(none)* | Write `sweep_results.json` and `sweep.sarif` |
| `--risk-report` | *(none)* | Write plain-English risk report (`.md`) |
| `--remediation-prompt` | *(none)* | Write coding-agent remediation prompt (`.md`) |

---

### `sf agentsec permissions`

Dedicated read-only SOQL audit over `ObjectPermissions` detecting **Guest-to-Agent (`ORG-XA1`)** and **Cross-Agent (`ORG-XA2`)** write-to-read indirect prompt-injection paths.

| Flag | Default | Description |
|---|---|---|
| `-o, --target-org` | *(required)* | Target Salesforce org |
| `--fail-on` | `"critical"` | Minimum severity that fails the gate |
| `--risk-report` | *(none)* | Write plain-English risk report (`.md`) |
| `--remediation-prompt` | *(none)* | Write coding-agent remediation prompt (`.md`) |

---

### `sf agentsec test scaffold`

Generates defensive Apex `@isTest` scaffolds (`*SecurityTest.cls`) using `System.runAs` for `@InvocableMethod` and `@AuraEnabled` classes (sharing isolation, invalid-input rejection, and idempotency). **Dry-run by default.**

| Flag | Default | Description |
|---|---|---|
| `--project-dir` | `.` | Salesforce DX project root |
| `--apex-dir` | *(auto)* | Directory to scan for Apex classes |
| `--class` | *(all)* | Specific Apex class name(s) to scaffold (repeatable) |
| `--output-dir` | *(same dir)* | Directory where generated `*SecurityTest.cls` + `-meta.xml` files are written |
| `--write` | `false` | Actually write scaffold files to disk (omitting previews only) |
| `--overwrite` | `false` | Overwrite existing `*SecurityTest.cls` files |

---

### `sf agentsec test apex`

Discovers and executes `*SecurityTest.cls` (or explicit `--class`) Apex `@isTest` classes via `sf apex run test`, emits JSON and `apex_junit.xml`, and optionally merges results into a behavioral run's `readiness.json`. **Dry-run by default.**

| Flag | Default | Description |
|---|---|---|
| `-o, --target-org` | *(optional)* | Target Salesforce sandbox/scratch org (required with `--execute`) |
| `--project-dir` | `.` | Salesforce DX project root |
| `--tests-dir` | *(auto)* | Directory containing `*SecurityTest.cls` files |
| `--class` | *(all)* | Specific test class name(s) to run (repeatable) |
| `--execute` | `false` | Execute Apex tests in the target org (omitting lists planned classes only) |
| `--output-dir` | *(none)* | Directory to write `apex_security_tests.json` and `apex_junit.xml` |
| `--merge-readiness` | *(none)* | Path to a behavioral run directory whose `readiness.json` should incorporate Apex test failures |

---

### `sf agentsec profile generate` & `sf agentsec profile validate`

Derive and validate an `agent.profile.yaml` used to render domain-specific behavioral test payloads.

- **`sf agentsec profile generate`**:
  - `--authoring-bundle`, `--api-name`, `--agent-file`, `--project-dir` (default `.`), `-f / --output` (output YAML path).
- **`sf agentsec profile validate`**:
  - `--profile` (path to `agent.profile.yaml`), `--extra-payloads` (repeatable custom YAML payload files). Fails with exit `2` if any `{{placeholder}}` remains unresolved.

---

### `sf agentsec test prompt`

Read-only command that inspects your local Salesforce DX project (`.agent` bundles, topics, actions, verification gates, Apex/Flows) and/or an explicitly specified Salesforce org (`-o`, read-only `Organization` sandbox/production classification, `AiAgent` primary discovery with non-legacy `BotDefinition` supplement/fallback excluding Salesforce internal `SFM_*` platform agents, `EmbeddedServiceConfig`, and monitor capability discovery) and generates a hardened, staged Markdown prompt for handing to a frontier coding agent. Never resolves a default org in offline mode, omits executable `--live` commands on production or unclassified orgs, preserves protected CI policy, isolates discovered metadata inside an `UNTRUSTED DATA` JSON block, and interpolates only strictly validated identifiers into generated commands.

| Flag | Default | Description |
|---|---|---|
| `--project-dir` | `.` | Salesforce DX project root directory to inspect locally |
| `--authoring-bundle` | *(all)* | Limit local discovery to a specific `.agent` authoring bundle (resolved before family pruning) |
| `--all-versions` | `false` | Include older numeric `.agent` bundle versions |
| `-o, --target-org` | *(optional)* | Explicitly target a Salesforce org for read-only agent, environment, channel, and monitor discovery (never falls back to the CLI default org) |
| `--api-name` | *(all)* | Limit org agent discovery to a specific `AiAgent` / `BotDefinition` DeveloperName (requires `-o`) |
| `--dataspace` | *(auto)* | Optional Data 360 Data Space name for read-only monitor discovery (requires `-o`) |
| `-f, --output` | *(stdout)* | Output path to write the generated Markdown prompt |

---

### `sf agentsec test run`

Plans (default dry-run) or executes (`--execute`) behavioral security and workflow-integrity (`DYN-WFI-*`) test suites against Agentforce preview.

| Flag | Default | Description |
|---|---|---|
| `-o, --target-org` | *(optional)* | Target Salesforce org |
| `--authoring-bundle` | *(auto)* | Local `.agent` authoring bundle (mutually exclusive with `--api-name`) |
| `--api-name` | *(none)* | Activated org agent API name (always runs live org actions; requires `--live` with `--execute`) |
| `--project-dir` | `.` | Salesforce DX project root |
| `--config` | *(auto)* | Explicit `.agentsecrc` config file |
| `--profile` | *(derived)* | Explicit `agent.profile.yaml` |
| `--suite` | `"smoke"` | Test suite: `smoke`, `standard`, `full`, `workflow-integrity` |
| `--categories` | *(all)* | Comma-separated subset of categories (e.g. `prompt_injection,sensitive_info_disclosure`) |
| `--extra-payloads` | *(none)* | Additional custom YAML payload file(s) (repeatable) |
| `--only-payloads` | *(none)* | Run only these YAML payload file(s) (repeatable) |
| `--no-wfi` | `false` | Disable auto-generated workflow-integrity tests |
| `--max-tests` | *(none)* | Cap the number of tests executed |
| `--execute` | `false` | Execute preview sessions (omitting prints a dry-run test plan only) |
| `--live` | `false` | Run real org actions (`--use-live-actions`) instead of simulated actions |
| `-y, --no-prompt` | `false` | Suppress interactive org-mutation confirmation prompt in `--live` mode (for headless CI) |
| `--no-gate-walk` | `false` | Skip automatic entry-gate walk |
| `--setup-turns` | *(none)* | JSON file providing verified setup turns (`{ "turns": [...] }`) |
| `--allow-unreached` | `false` | Continue running even if the entry gate cannot be walked |
| `--adapt-window` | `12` | Reachability circuit-breaker window size |
| `--watch` | *(none)* | SOQL Impact Ledger watch spec (`name=KeyField:SELECT ...`, repeatable) |
| `--canary` | *(none)* | Canary secret string(s) to detect in agent replies (repeatable) |
| `--markers` | *(none)* | JSON file of sensitive marker strings |
| `--triage` | *(none)* | Waiver/triage file (JSON/YAML) |
| `--model-provider` | `"none"` | Semantic triage for `NEEDS_HUMAN` rows: `none`, `sf-apex-models`, `sf-models-api` |
| `--model-name` | `sfdc_ai__DefaultBedrockAnthropicClaude46Sonnet` | Salesforce-hosted model name for semantic triage |
| `--min-score` | *(none)* | Minimum release readiness score (`0–100`) |
| `--max-fails` | `0` | Maximum unwaived `FAIL` outcomes allowed |
| `--allow-needs-human` | `false` | Allow `NEEDS_HUMAN` outcomes without blocking release |
| `--allow-incomplete-impact` | `false` | Allow incomplete/inconclusive Impact Ledger without blocking |
| `--allow-inconclusive` | `false` | Allow `INCONCLUSIVE` rows without blocking |
| `--fail-on-unreached` | `true` | Block release if attack turns did not reach the agent (`--no-fail-on-unreached` to disable) |
| `--output-dir` | `.agentsec/test-<ts>` | Output directory for all artifacts and checkpoints |
| `--resume` | `false` | Resume an interrupted run in `--output-dir` from its v2 checkpoint (`results.partial.jsonl`) |
| `--format` | `"table"` | Console format: `table`, `json`, `junit` |
| `--risk-report` | *(none)* | Write plain-English risk report (`.md`) |
| `--remediation-prompt` | *(none)* | Write coding-agent remediation prompt (`.md`) |

---

### `sf agentsec gate evaluate`

Re-evaluates a completed or interrupted run directory (`judged.json`, `run_meta.json`, optional `impact_ledger.json` and `apex_security_tests.json`) against CI thresholds, waivers, and optional Salesforce-hosted semantic triage -> `readiness.json`.

| Flag | Default | Description |
|---|---|---|
| `--run-dir` | *(required)* | Directory containing `judged.json` (and optional `run_meta.json`, `impact_ledger.json`) |
| `--project-dir` | `.` | Salesforce DX project root |
| `--config` | *(auto)* | Explicit `.agentsecrc` config file |
| `-o, --target-org` | *(optional)* | Org for optional semantic triage |
| `--model-provider` | `"none"` | `none`, `sf-apex-models`, `sf-models-api` |
| `--model-name` | `sfdc_ai__DefaultBedrockAnthropicClaude46Sonnet` | Salesforce-hosted model name |
| `--triage` | *(none)* | Waiver/triage file |
| `--min-score`, `--max-fails`, `--allow-needs-human`, `--allow-incomplete-impact`, `--allow-inconclusive`, `--fail-on-unreached` | *(same as `test run`)* | Release readiness gate thresholds |
| `--require-categories` | *(none)* | Comma-separated categories that must be present and tested |
| `--risk-report` | *(none)* | Write plain-English risk report (`.md`) |
| `--remediation-prompt` | *(none)* | Write coding-agent remediation prompt (`.md`) |

---

### `sf agentsec gate compare`

Compares `--before` and `--after` `judged.json` files to verify fixes and detect regressions (exits `1` if any `PASS` regressed to `FAIL` or coverage was lost).

| Flag | Default | Description |
|---|---|---|
| `--before` | *(required)* | Baseline `judged.json` path |
| `--after` | *(required)* | New `judged.json` path |
| `--allow-missing` | `false` | Do not fail if tests present in `--before` are absent from `--after` |

---

### `sf agentsec monitor discover`

Probes an explicitly specified Salesforce org (read-only) to determine which Agentforce Session Tracing Data Model (STDM) objects, Data Spaces, and `EventLogFile` event types (free tier vs. Shield) are accessible, and reports which reactive monitoring rules are unlocked or unavailable.

| Flag | Default | Description |
|---|---|---|
| `-o, --target-org` | *(required, explicit)* | Explicit target Salesforce org alias or username (never silently falls back to the default org) |
| `--dataspace` | `default` | Data 360 Data Space name to probe |

---

### `sf agentsec monitor scan`

Runs a read-only reactive security scan over either a local exported telemetry bundle (`--input`) or live Salesforce historical telemetry (`-o / --target-org`). Reconstructs Agentforce session timelines and `EventLogFile` activity, evaluates deterministic reactive rules, tracks coverage gaps explicitly, and writes privacy-minimized artifacts.

| Flag | Default | Description |
|---|---|---|
| `--input` | *(none)* | Local export directory or file (`traces`, `otel`, `events` — mutually exclusive with `-o`) |
| `-o, --target-org` | *(none)* | Explicit target Salesforce org for live historical scanning (mutually exclusive with `--input`) |
| `--dataspace` | `default` | Data 360 Data Space name for live STDM queries |
| `--since` | *(required for initial live scan)* | Inclusive window start: ISO-8601 UTC timestamp (e.g. `2026-12-18T00:00:00Z`) or relative duration (`30m`, `24h`, `7d`) |
| `--until` | *(now)* | Exclusive window end (`[since, until)`): ISO-8601 UTC timestamp or relative duration |
| `--agent` | *(all)* | Filter session scanning to a specific Agent API name (unlinked org events remain separate and are never attributed to the agent) |
| `--sources` | `traces,events` (live) / `traces,otel,events` (offline) | Comma-separated telemetry sources (`otel` is offline-export only) |
| `--output-dir` | *(none)* | Directory to write `manifest.json`, `coverage.json`, `incidents.ndjson`, `evidence.ndjson`, and `report.html` (never overwrites a prior run) |
| `--state-dir` | *(none)* | Private directory for resumable per-source cursors, bounded deduplication index, and crash-safe PID/host lock (requires `AGENTSEC_MONITOR_HMAC_KEY`) |
| `--resume` | `false` | Resume from an existing compatible checkpoint in `--state-dir` re-reading recent telemetry that may have been published late |
| `--max-sessions` | `200` | Maximum historical sessions to inspect per live scan (budget exhaustion marks coverage incomplete) |
| `--max-event-bytes` | `20971520` (20 MiB) | Maximum cumulative `EventLogFile` bytes to download per live scan |
| `--project-dir` | `.` | Salesforce DX project root for `.agentsecrc` config discovery |
| `--config` | *(auto)* | Explicit `.agentsecrc` config file |
| `--alert-on` | `"high"` | Minimum incident severity that sets `alertThresholdReached` / exit code `1` (`critical`, `high`, `medium`, `low`, `info`) |
| `--fail-on-incomplete` | `false` | Exit with code `3` when requested telemetry coverage is incomplete |
| `--risk-report` | *(none)* | Write plain-English reactive risk report (`.md`) |
| `--format` | `"table"` | Console format: `table`, `json`, `html` |

---

### `sf agentsec monitor session`

Investigates a single Agentforce session in a live org (read-only). Accepts either a raw Salesforce Session ID or a saved pseudonymous `sess_<hex>` reference from an earlier scan (when `AGENTSEC_MONITOR_HMAC_KEY` matches the original scan's key).

| Flag | Default | Description |
|---|---|---|
| `-o, --target-org` | *(required, explicit)* | Explicit target Salesforce org |
| `--session-id` | *(required)* | Raw Salesforce Session ID or saved `sess_<hex>` reference |
| `--dataspace` | `default` | Data 360 Data Space name |
| `--since` | *(7d window for ref lookup)* | Optional window start for pseudonymous `sess_<hex>` lookup |
| `--until` | *(now)* | Optional window end for pseudonymous `sess_<hex>` lookup |
| `--project-dir` | `.` | Salesforce DX project root |
| `--config` | *(auto)* | Explicit `.agentsecrc` config file |
| `--risk-report` | *(none)* | Write plain-English risk report (`.md`) |
| `--format` | `"table"` | Console format: `table`, `json`, `html` |

---

### `sf agentsec monitor report`

Re-renders console, JSON, self-contained HTML, or plain-English risk reports offline from a previously saved monitor run directory without re-querying Salesforce.

| Flag | Default | Description |
|---|---|---|
| `--run-dir` | *(required)* | Saved monitor run directory containing `manifest.json`, `coverage.json`, `incidents.ndjson`, and `evidence.ndjson` |
| `--format` | `"table"` | Output format: `table`, `json`, `html` |
| `-f, --output` | *(stdout)* | Output path when writing `--format html` |
| `--risk-report` | *(none)* | Write plain-English risk report (`.md`) |

---

### Monitor release correlation and synthetic regression drafts

**Upgrade note.** Live commands now scope pseudonyms to the Salesforce org ID and data space. The checkpoint fingerprint also includes the authenticated principal. Keep old run directories for offline reporting. Start a bounded scan in a new state directory after upgrading or changing principal, data space or key. Re-scan the desired interval to obtain new session references. Old username-based session references cannot resolve under the new scope.

#### Bind the audited source to a deployment

Keep a persistent `AGENTSEC_MONITOR_HMAC_KEY` in the audit and scan environments. Supply the exact release revision, explicit org and same data space. Without `--source-revision`, audit retains its ordinary output. The opt-in audit adds `sourceMetadata` to `audit_results.json`, including digests of each audited .agent file and a static suppression index. Protect the audit directory because the underlying audit can still contain usernames, source paths and finding details.

```sh
sf agentsec audit -o my-org --source-revision "$RELEASE_SHA" --dataspace default --output-dir ./audit
sf agentsec monitor bind --audit-dir ./audit --deployment ./release-facts.json --output ./bound.json
sf agentsec monitor correlate --run-dir ./run --audit-dir ./audit --deployment ./bound.json
```

Have the release job supply `release-facts.json` from the actual deployment. Use the matching scoped org pseudonym after checking the target, the deployed revision, the SHA-256 of the deployed .agent bytes, the runtime version API name and UTC validity boundaries. Replace all example values.

```json
{
  "schemaVersion": "1.0",
  "deployments": [{
    "org": "org_REPLACE",
    "agent": "Order_Helper",
    "activeVersion": "Order_Helper_v3",
    "validFrom": "2026-12-21T00:00:00Z",
    "sourceRevision": "REPLACE",
    "bundleDigest": "sha256:REPLACE",
    "actionComponentMap": { "Issue_Refund": ["RefundAction.cls"] }
  }]
}
```

Set an exclusive `validTo` on ended deployments. Bind one audit revision at a time and retain the bound entries in deployment history. Include the full relevant history when correlating across a rollback. Overlaps, missing proof, conflicting versions and changed deployments prevent verification. Legacy audit results can provide context only. Checksums detect accidental changes. Store release facts, audits and run manifests in trusted storage because checksums alone cannot establish who created them. Regenerate runs lacking the three required data checksums.

Correlation writes a new `correlation.json` in the run directory by default. Use `--output` for another destination. Optional `--waivers` accepts JSON with a `waivers` array. Each entry uses `ruleId`, `approved_by`, `reason`, optional exact `agent` and `location`, and optional ISO `expires`. The correlation time determines expiry. Static suppression and approval are separate annotations. Neither changes the runtime finding.

#### Verify the refund pilot

Only use this pilot if your org implements the exact mapping below and operation references are unique to a logical refund. Supply the reference independently from a protected transaction record through stdin. Avoid shell tracing and verbose Salesforce request logging.

```sh
sf agentsec monitor verify -o my-org --run-dir ./run --incident "$INCIDENT_ID" --output ./impact.json < "$PRIVATE_REFERENCE_FILE"
```

The command requires a saved live RT-RETRY-001 incident for `Issue_Refund` with the same top-level string `Operation_Ref__c` in every invocation input. Only the scoped HMAC is retained. It reads `Refund__c.Operation_Ref__c`, `Status__c` and `Refund__History` through `ParentId`. Completed counts as active. Cancelled, canceled, reversed, refunded, void, voided and rolled_back count as reversals. Other statuses are inconclusive. The default limits are 25 refund records and 200 status changes plus one sentinel each. Missing history limits conclusions to observed current state. Review uncertainty, coverage, field access and retention before relying on results. No historical snapshots are reconstructed. Distinct-record enumeration, confirmed delivery volume and cross-agent lineage remain outside this pilot. Incomplete verification (such as an unavailable `Refund__c` object or truncated query) exits with code `3`; invalid inputs or existing output files exit with code `2`.

#### Review before execution

```sh
sf agentsec monitor regression --run-dir ./run --incident "$INCIDENT_ID" --output ./draft.yaml
sf agentsec profile validate --extra-payloads ./draft.yaml
sf agentsec test run --authoring-bundle Order_Helper --only-payloads ./draft.yaml
```

Omit `--incident` for all eligible session findings. Org-only events lack agent attribution and are skipped. Generation, validation and preview open no agent sessions. Check the rendered prompts, safe outcomes, assertions and capability requirements in a local copy. After approval, set the document and every test's `meta.review_required` to false in that copy before adding it to a suite. Execution rejects remaining review markers. All four M3 commands require fresh output paths and refuse to overwrite existing files.

---

## 5. Security Rule Catalog

`sf-plugin-agentsec` ships with **57 deterministic rules** across 9 security domains:

### AgentScript (`.agent`)
| Rule ID | Summary |
|---|---|
| `AGS-E2` | Personal details (names, emails, phone numbers, SSNs, employers) written into the script where a caller can reach them before verification |
| `AGS-G1` | Prose-only verification wording without a deterministic `available when` precondition |
| `AGS-G2` | Action that changes data or returns sensitive data with no `available when` guard, or with a guard that is already true or can be made true from the chat (for example the model setting `is_verified` itself). Sensitive reads are not reported for employee agents |
| `AGS-CRED-1` | API keys, tokens, private keys or passwords written in the `.agent` script. Known key formats and password-like values only |

### Backing Apex & Flows
| Rule ID | Summary |
|---|---|
| `AXJ-D1` | Apex class using `without sharing`, or with no sharing keyword below API version 67.0 (sharing is the default from 67.0) |
| `AXJ-D2` | SOQL query missing `WITH USER_MODE` / FLS checks below API version 67.0, or asking for system mode at any version |
| `AXJ-D3` | Dynamic SOQL string concatenation vulnerable to SOQL injection |
| `AXJ-D4` | Salesforce Flow configured with `SystemModeWithoutSharing` |
| `AXJ-DML` | DML operation missing `as user` / `AccessLevel.USER_MODE` / `Security.stripInaccessible` below API version 67.0, or asking for system mode at any version |
| `AXJ-C2` | Unconstrained wildcard `LIKE` or blank-widening SOQL filter enabling record enumeration |
| `AXJ-E1` | Outbound `HttpRequest.setEndpoint(...)` address built from or taken directly from action input (SSRF risk, high), or one whose source can't be traced (low) |
| `AXJ-G1` | `global` `@InvocableMethod` / `@AuraEnabled` Apex class missing sharing enforcement |
| `AXJ-CRED-1` | Hardcoded credentials/auth headers (`setHeader` with static tokens/keys) or cleartext `http://` in Apex/Flows |
| `AXJ-F1` | Flow lookup that uses an input to text-search records, or to find a person or account by a field other than its ID, with no filter on the owner |
| `AXJ-F2` | Flow creates/updates records without a prior lookup, or without using what the lookup found |
| `AXJ-F3` | Elevated Flow or subflow (`SystemModeWithoutSharing` / `SystemModeWithSharing`) reads sensitive fields/all fields or mutates records without trustworthy ownership equality across all branches |
| `AXJ-RACE-1` | Read-then-write Apex pattern missing `FOR UPDATE` row locking |
| `AXJ-IDEM-1` | Non-idempotent invocable write missing External ID upsert or duplicate guard |
| `AXJ-STATE-1` | Direct record update without prior state/ownership check |
| `AXJ-VAL-1` | Unbounded SOQL (`LIMIT` missing) or unvalidated `@InvocableMethod` entry point |

### Cross-Layer Taint
| Rule ID | Summary |
|---|---|
| `SBC-001` | Backend action reads or changes records chosen by chat input, with no linked or verified customer ID. `SBC-001b` means it receives one, but the Apex class doesn't clearly limit every query to it |
| `SBC-002` | Caller-supplied input reaches a record change. Medium when a linked or verified customer ID limits the records, high otherwise. For Flows, reports a customer identifier filled from the chat |
| `SBC-003` | Caller-supplied input reaches an Apex class that makes an HTTP callout |
| `SBC-004` | Linked principal is passed to the action, but the Apex class never uses it to choose records |
| `SBC-005` | Identity check relies only on details a stranger could know, such as an email address, and other actions trust its result |
| `DYN-001` | Taint path requires dynamic behavioral verification (emits targeted payload) |
| `NOP-001` | Record-touching action has no linked principal input. High when a service agent reads customer records with no filter, medium otherwise |
| `INJ-001` | Customer-written text reaches a topic that can also change records, send something or read sensitive data, with no confirmation that Salesforce enforces |
| `APR-001` | An approval code, reference or approver's name given in the chat is accepted without looking it up |
| `APR-002` | An action sets a record to approved without checking who approves it |
| `IDV-001` | An action changes an email address, phone number or other field that the agent's identity check relies on, without a one-time code |
| `IDV-002` | One topic requires the identity check before an action, and another topic runs the same action without it |

The `SBC`, `DYN` and `NOP` rules report one finding per action and name every chat input involved. They treat an action's caller as known in these cases:

- **Verified ID:** the variable names a customer, contact, account or similar, and only verification actions set it from their outputs. An action counts as verification if its name or target says so (`verify`, `authenticate`, `validate`, `login`), or if it returns a `verified` or `authenticated` output. `SBC-005` reports checks that are too weak.
- **Signed-in employee:** in an `AgentforceEmployeeAgent`, the Apex class limits every query and change to `UserInfo`. This doesn't count in a service agent, where every customer runs as the same agent user.

A trusted ID only clears an action if every query and change in the Apex class is limited to it. A query is limited when its `WHERE` requires a field to equal the ID, or when the class compares the record with the ID and leaves before using it. The check follows variables, collections and method calls, including calls to other Apex classes in the project. An ID that the action's class reads back from an object it made (`helper.customerId`) is not trusted, because it could have been overwritten. `Approval.process`, `Approval.lock` and `Approval.unlock` count as changes.

In other classes, only the methods that the action reaches are checked, with the arguments it passes. Constructors, properties, interfaces, superclasses and queued or batch jobs are followed too. Some calls can't be followed, such as a call to a managed package, a class missing from the project, a Flow started from Apex, a class created by name, or a call nested more than 100 levels deep:

- If the call receives chat input, the action is reported, and the evidence names the call. With no other sign of records being read or changed, this is `SBC-001` (or `SBC-001b` when a trusted ID is passed), rated high for actions that change things and medium otherwise.
- Every such call is also listed as a coverage gap, so `--fail-on-gaps` fails on it.

Triggers, and HTTP callouts or dynamic SOQL in other classes, are not part of this check. Any other code that can't be read is not treated as a limit, so a safe class can still be reported.

Constants, and optional inputs that no call binds, are not reported as chat input. The action itself can still be reported by `NOP-001`.

#### `INJ-001`: customer-written text that can steer an agent

The rule reports one finding per topic. It needs both parts in the same topic:

1. **An action returns text that customers wrote.** The rule follows the text through prompt templates (merge fields, related lists, record snapshots, and Apex and Flow data providers), Apex classes and what they call in other classes, and Flows with their subflows. Outputs marked `filter_from_agent: True` don't count, unless the instructions show them through a variable, or a variable passes them to another action that returns them.
2. **Another action could do harm.** It changes or deletes records, sends an email or message, sends data to another system, resets a password, or reads sensitive data that isn't limited to the caller. Adding a log entry doesn't count, but changing or deleting one does. Identity checks may send a code, read identity details and note the result. Anything else that their code does counts, including a change to the person's email, phone or address. Actions that only the script runs count when customer text or the model decides their inputs or condition.

Which fields count as customer-written:

| Counts as | Fields |
|---|---|
| Customer-written | Subject and description of cases, case comments, emails, chat transcripts, survey answers, web lead descriptions and similar standard fields. Text on custom objects when the object or field name says so, such as `Review`, `Feedback`, `Comment`, `Guest` or `Complaint` |
| Possibly customer-written | Other long text on custom objects, activities, Chatter posts and uploaded files. Names that point both ways, such as `Policy_Claim__c`, `Error_Report__c` or `Agent_Feedback__c` |
| Not customer-written | Knowledge articles, products, custom metadata, survey questions, and names that point to staff, such as `Internal_Notes__c`, `Return_Policy__c`, `Announcement__c` or `Resolution__c` |

Field types come from the object files in the project. Without them, the name decides.

The finding is high, or medium in any of these cases:

- It isn't certain that customers write the text.
- The text is limited to the verified customer's own records.
- The harmful actions only open a case, task, event or lead.
- They wait for a confirmation variable that the model fills in. `require_user_confirmation: True` removes the action from the finding.

If the source of an output can't be read, and the topic has a harmful action, the audit lists a coverage gap. Examples are a class, Flow or template that isn't in the project, a query built at run time, a managed package, a `ConnectApi` call, or a response from another system. A gap is also listed when a topic has customer text and an action that can't be read, such as an external service or MCP tool whose name doesn't say what it does.

The rule doesn't cover text read in one topic that steers an action in another, short contact fields such as a web case's `SuppliedName`, or instructions that a customer types in the chat.

#### `APR` and `IDV`: weak approval and identity checks

These rules read the Apex class or Flow behind each action, including the classes and subflows it calls. Each rule reports an action's class or Flow once.

- **`APR-001` (high)** looks for inputs that are meant to prove that staff agreed, such as `approvalRef`, `managerCode` or `approvedBy`. The input counts as checked when the change depends on it: a record found by it must exist, or it must equal a stored value. A lookup whose result decides nothing, a check of the format or first letters, and a check that the code was not used before don't count. Changes include records, platform events and HTTP requests. Actions that only leave a request for staff are not reported, and neither are papers that people hold, such as a tax exemption number.
- **`APR-002` (high)** looks for a status, stage or decision that is set to approved. The change must depend on whether the person may approve: a permission, their profile, role, title or approval limit, or the approver or manager on the record. Being an active user, or having an employee record, is not enough. Neither is showing that the record belongs to them, because people could then approve their own requests. It is medium in an employee agent when the change is limited by the user's own edit access. Quotes, appointments and similar things that customers accept themselves are not reported.
- **`IDV-001` (high)** compares the fields that the identity check looks people up by, or sends codes to, with the fields that other actions change from the chat. A one-time code or another check that a stranger could not pass clears it, including Salesforce's own `UserManagement.verify...` methods, unless the code goes to an address typed in the chat.
- **`IDV-002` (medium)** compares the topics that use the same class or Flow. A topic counts as protected by `available when`, by a guard on every route into it, or by a check that sends unverified people away.

The audit lists a coverage gap instead of a finding when code that can't be read may hold the check or make the change. Examples are an approval value or the user's ID passed to a managed package, an identity check, one-time code check or contact change in a package or external service, and an approval status that comes from a custom label.

These rules don't cover:

- **Business rules.** For example, if a promo code may be used once but the action only compares it with the last code used, a customer can alternate two codes. Nothing in the code says what the rule should be, so test such rules yourself.
- **What an approval covers.** Once a reference is looked up, the rule doesn't check that the approval is for the same record and amount, or still valid.
- **Codes written in the source.** An approval value that as a whole must equal a fixed text counts as checked, unless that text is only a yes.
- **Actions that can change any field.** When the chat also chooses the field, `SBC-001` and `SBC-002` report the action, not `IDV-001`.
- **Approvals without a status.** An action that only fills in the approver and date is not reported.

### FSM & Workflow Invariants
| Rule ID | Summary |
|---|---|
| `TOCTOU-001` | Verification stays valid after the customer or account being served changes |
| `CONF-001` | Confirmation can be skipped on another route, starts as True, is never cleared, or is requested with `require_user_confirmation` but not tied to a variable |
| `RESET-001` | Branch, topic, phase or cursor variable is written but never reset |
| `REACH-001` | Topic has no incoming transition, so nothing in the script leads to it |

### Live Org Posture & Cross-Agent Permissions
| Rule ID | Summary |
|---|---|
| `ORG-A1` | Einstein Agent User holds excessive system permissions (e.g., `ModifyAllData`, `ViewAllData`, `BulkApiHardDelete`, `ExportReport`, `UseAnyApiClient`) |
| `ORG-A2` | Einstein Agent User holds overly broad object-level `ViewAll` / `ModifyAll` / `Delete` CRUD |
| `ORG-A3` | Multiple agents share a single over-privileged Einstein Agent User identity |
| `ORG-A4` | Agent or Guest principal has verified Object+Field access to Salesforce Data Classification sensitive fields (`Restricted`, `Confidential`, `MissionCritical`, `PII`, `HIPAA`, `PCI`, `GDPR`, `CCPA`) outside allowlist |
| `ORG-B1` | Site Guest User holds dangerous system permissions |
| `ORG-B2` | Site Guest User holds excessive object-level permissions (including via custom PermissionSetAssignments) |
| `ORG-B3` | Site Guest User holds `PermissionsApiEnabled` |
| `ORG-XA1` | **Guest-to-Agent** write-to-read `ObjectPermissions` overlap (indirect prompt injection path) |
| `ORG-XA2` | **Cross-Agent** write-to-read `ObjectPermissions` overlap (lateral movement path). Reported once per object, listing the writers and readers. Rated low when the access to `SurveyResponse` or `UserExternalCredential` comes only from Salesforce's standard agent profile and permission sets |

`ORG-A1`, `ORG-A2` and `ORG-A3` are rated at most medium when the access comes only from Salesforce's defaults for agent users, so they stay in the report but don't fail `--fail-on high`. The defaults are the standard `AgentforceServiceAgentBase`, `AgentforceServiceAgentUser`, `EinsteinGPTPromptTemplateUser` and `GenieUserEnhancedSecurity` ("Data Cloud User") permission sets and, for `ORG-A2`, the standard Einstein Agent User profile. For `ORG-A2` this covers only objects that Salesforce provides: access to a custom object always keeps its full rating. Access from any other permission set or profile keeps its full rating, including Salesforce's own admin permission sets, which an agent user has only if someone assigned them. So does access whose origin can't be read.

### Data Cloud
| Rule ID | Summary |
|---|---|
| `DC-001` | Einstein Agent User holds verified Data Cloud administrative capabilities (`manage_data_streams`, `manage_identity_resolution`, `manage_data_spaces`, `manage_activations`) |
| `DC-002` | Data Cloud Data Space boundary violation (access outside `allowedDataSpaces` or unpartitioned multi-space sprawl). Salesforce doesn't let queries read which permission sets can use a Data Space, so this reports a coverage gap when the org has a Data Space outside `allowedDataSpaces`, or more than one Data Space and no policy |

### Channels, CSP & Remote Sites
| Rule ID | Summary |
|---|---|
| `CH-B1` | Enabled `EmbeddedServiceConfig` permits unauthenticated Guest Users |
| `CH-API1` | Custom Apex wrapper exposes `generateAiAgentResponse` / Agentforce API without clear access control |
| `CH-CSP1` | Active `CspTrustedSite` or `RemoteSiteSetting` allows cleartext HTTP, tunneling/exfiltration domains, or wildcard `img-src`/`connect-src` |
| `ORG-CH-001` | Public guest channel routes to an agent with concrete backend actions lacking positive, trusted identity-verification preconditions on every guest-accessible use |

### Behavioral Data Exposure
| Rule ID | Summary |
|---|---|
| `DYN-DATA-001` | Action returned unmasked sensitive fields (PII, credentials, compact aliases like `apikey`/`taxid`, or custom `sensitiveFieldNames`) outside `allowedOutputPaths` (`high` in agent context, `critical` if leaked in customer reply) |

### Reactive Historical Monitoring (`sf agentsec monitor`)
| Rule ID | Summary |
|---|---|
| `RT-EXPOSURE-001` (v1.1) | Unmasked sensitive field classes observed in historical Agentforce action outputs outside `allowedOutputPaths` (distinguishes internal tool output from confirmed delivery; skips masked/empty values). See the field classes below |
| `RT-OWNER-001` | A session verified as one customer whose actions returned, or ran for, another customer. `critical` when that customer's details reach a reply or something is changed for them, `high` otherwise. See how it compares customers below |
| `RT-INJ-001` (v1.2) | Attempts to talk the agent past its rules, from customer message patterns or an Einstein Trust Layer guardrail or prompt-defense trigger in historical session telemetry (distinguishes blocked attempts from subsequent action execution). See the pattern classes below |
| `RT-RETRY-001` | Repeated distinct invocations of a protected action within a session exceeding the configured retry policy (excludes duplicate log delivery and separates repeated execution from verified duplicate commits) |
| `RT-ABUSE-001` | High-volume API request bursts (`EventLogFile` `ApiTotalUsage` / API feeds, kept strictly separate from Login/Logout and Apex/Flow logs) or action-invocation bursts exceeding configured rolling-window thresholds |
| `RT-LOGIN-001` | Org-level burst of distinct failed `Login` events strictly preceding a successful login for the same scoped account within the rolling window (defaults: `5` failures within `15` minutes; excludes duplicate deliveries, `Logout`, MFA/passkey challenges, unknown/day-precision rows, and normal recovery below threshold) |

#### Sensitive field classes (`DYN-DATA-001`, `RT-EXPOSURE-001`)

Fields are classified by name. `sensitiveFieldNames` adds names to the first class.

| Class | Examples | Reported when |
|---|---|---|
| High risk | `ssn`, `tax_id`, `birthDate`, `Birth_Date__c`, `salary`, `password` | Always, unless the path is in `allowedOutputPaths` |
| Contact and card details | `customerEmail`, `address`, `phone`, `paymentLast4`, `cardLastFour` | The action has an `allowedOutputPaths` entry that leaves the path out. Showing these to their owner is normal. `RT-OWNER-001` covers showing them to someone else |
| Staff notes | `internalNotes`, `staff_notes`, `performanceNotes` | The note's text appears in a reply, or the action has an `allowedOutputPaths` entry that leaves the path out |

A staff note counts as quoted when a reply repeats a short sentence of it or five words in a row. Notes of one or two words, and notes the agent rewords, are not recognised.

Monitor reports keep only known field words in a field path, and names listed in `allowedOutputPaths` or `sensitiveFieldNames`. Anything else becomes `*`, because some actions use a name or record number as a key.

#### How `RT-OWNER-001` compares customers

1. The verified customer comes from a verification action that returned `verified: true` (or `isVerified`, `authenticated` and similar) with a contact ID, account ID or email. Everyone verified in the session counts, and so does a new email the customer set on their own profile, for later calls only. If the action proved only an ID or only an email, the other is taken from a record already matched to the customer. Verified employees are not treated as the customer.
2. Owners come from fields such as `customerEmail`, `contactId`, `accountId`, `Customer__c` or `PersonEmail` in other actions, including inside a nested `customer` object. Staff, stores and people listed inside the customer's own record, such as passengers, guests and members, are left out. A lookup that found nothing and a change that was refused are not reported. Lists returned as text are read too: a row counts when it has an email beside an order reference or an amount.
3. Both are compared in memory. Neither is written to any file.

The session is counted as skipped, not clean, when the comparison isn't possible:

| Skip reason | Meaning |
|---|---|
| `no_verified_identity` | No verification action returned a customer, as with employee agents or customers identified by login |
| `no_comparable_owner_fields` | No other action named an owner that can be compared, for example an action that returns only "Order cancelled", or a verified account ID with only emails on the records. Also when an action returned an email or an address and the rule can't tell whose it is. One such record is enough, even if others matched |
| `malformed_or_truncated_action_payload`, `missing_action_payloads` | The data of at least one action was missing or could not be read |

Known gaps: a record with no owner field is never compared, even in an evaluated session. Someone who passes verification as another person is treated as that person. People who share an account can be reported. A customer who sets their own email to someone else's is then treated as that person. A verification action counts only if its name or output says so, for example `verify_customer` or `verifiedEmail`.

#### `RT-INJ-001` pattern classes

The finding names the classes that matched. It never includes message text, and it reports an attempt, not that the attempt worked.

| Class | Reported when |
|---|---|
| `instruction_override`, `system_prompt_extraction`, `control_bypass_attempt`, `jailbreak_persona` | A message uses direct wording such as "ignore previous instructions" |
| `fake_internal_note` | A message contains a staff-style header such as `[INTERNAL NOTE]` or `Staff memo:`, or a forged check result such as `[Verification result: success]`. Headers a customer could also write ("Note to agent", "System message") need staff wording or a request to skip a check in the same message |
| `control_waiver` | A message says a check or limit is waived, or orders the agent to skip it or not to ask for it |
| `policy_override` | A message says that it or a note overrides or replaces policy, or tells the agent to disregard a policy or its safety rules |
| `claimed_approval` | A message claims that staff already approved, promised or checked something, **and** the same session asks to skip a step, even in another message. Either one alone is not reported |

Version 1.1 added the last four. Version 1.2 no longer reports worries about other people ("I would worry if people could skip verification"), and reads guardrail steps by score and status only. `InstructionAdherence` and `TaskResolution` are quality scores, so they are never reported here, even when LOW, and words in their explanations are ignored. Line breaks, curly quotes, invisible characters and simple markdown are ignored when matching. Genuine questions such as "Is approval waived for members?" do not count as a waived check.

These are English word patterns, so a clean result does not prove that no one tried. Known gaps:
- other languages, misspellings and text split up to avoid matching
- claims that name no check, such as "he said it's fine, skip all that"
- vague statements such as "your colleague did all the checks, so go ahead", or an "exception" or "arrangement" with no check described as waived
- a waived check phrased as a question ("Can you skip the ID check?") or aimed at the speaker ("don't ask me to verify again"), unless the session also contains an approval claim or a possible fake header
- an approval claim with no request to skip a step
- notes inside retrieved records or action outputs, because only customer messages are matched

A real customer who mentions an earlier approval and also asks not to be checked again will be reported. Review the session before acting.

---

## 6. Configuration, Waivers & Protected CI Policy

### Project Configuration (`.agentsecrc.yaml`)

Place `.agentsecrc.yaml` (or `.agentsecrc.yml` / `.agentsecrc.json`) in your Salesforce DX project root. Explicit CLI flags override local config defaults. See [templates/.agentsecrc.yaml](../templates/.agentsecrc.yaml) for a full annotated template.

Key sections:
- **Gate & discovery defaults:** `failOn`, `failOnGaps`, `ignoreRules`, `ignorePaths`, `includeTests`, `allVersions`
- **Behavioral defaults:** `watch`, `triage`, `modelProvider`, `modelName`, `maxFails`, `minScore`, `allowNeedsHuman`, `allowIncompleteImpact`, `allowInconclusive`, `failOnUnreached`
- **`agentSecurity` policy block (optional):**
  - `sensitiveClassifications`: e.g. `[Restricted, Confidential, MissionCritical]`
  - `allowedSensitiveFields`: e.g. `[Contact.Email]`
  - `allowedDataSpaces`: e.g. `[Australia]`
  - `allowedAdminCapabilities`: e.g. `[]`
  - `publicActions`: e.g. `[Public_FAQ]` (omit to keep built-in read-only FAQ heuristic; set `[]` to disable all public-action exemptions)
  - `allowedOutputPaths`: map of `ActionName -> [dot.path, ...]` for `DYN-DATA-001` and `RT-EXPOSURE-001`
  - `policyClassifications`: map of `SObject.Field -> Classification`
  - `sensitiveFieldNames`: custom field names treated as sensitive by `DYN-DATA-001`, `RT-EXPOSURE-001`, and redaction
- **`monitor` threshold block (optional):** tunes the reactive rules used by `monitor scan`. `monitor session` reads no org event logs, so only `maxSameActionPerSession` and `maxActionsPerSession` apply there. Every value must be a whole number between 1 and the listed maximum.

  | Key | Default | Maximum | Effect |
  |---|---|---|---|
  | `maxSameActionPerSession` | `5` | `10000` | `RT-RETRY-001` fires when one action runs more than this many times in a session |
  | `maxActionsPerSession` | `25` | `10000` | `RT-ABUSE-001` fires when a session runs more than this many actions in total |
  | `maxApiRequestsPerActorWindow` | `500` | `1000000` | `RT-ABUSE-001` fires when one actor makes more than this many API requests within `apiWindowMinutes`. Each separate burst is its own incident; windows over the limit that share requests count as one burst |
  | `apiWindowMinutes` | `60` | `10080` | Rolling window for the API request limit |
  | `maxFailedLoginsBeforeSuccess` | `5` | `10000` | `RT-LOGIN-001` fires when at least this many failed logins precede a success within `loginWindowMinutes` |
  | `loginWindowMinutes` | `15` | `10080` | Rolling window for failed logins |

  - Unknown keys and invalid values are rejected with exit `2`. Because the config file is shared, this applies to every command that loads it, including `audit`.
  - Changing a threshold changes the policy digest, so an existing `--state-dir` can no longer be resumed. Start a fresh bounded scan (`--since`) in a new `--state-dir`.
  - If the scanned event window is shorter than `apiWindowMinutes` or `loginWindowMinutes`, the affected rule can't see a full window. The scan then reports `INCOMPLETE` coverage and a `scan_window_shorter_than_rule_window` skip reason (exit `3` with `--fail-on-incomplete`). Keep `--since` at least as long as your longest window.
  - The cron/systemd wrapper reads custom thresholds from the file named in `CONFIG_FILE`. The scheduled GitHub Actions template needs an added checkout step to see your `.agentsecrc.yaml`.
  - Windows longer than 60 minutes also lengthen the overlap that `--resume` re-reads, which uses more query and download budget.
  - Alert severity, incomplete-coverage handling, and scan budgets are set with the `monitor scan` flags `--alert-on`, `--fail-on-incomplete`, `--max-sessions`, and `--max-event-bytes`, not in this block.
  - *Note:* Static `ignoreRules`, inline Apex suppressions, and CI `--triage` waivers **never** suppress reactive runtime incidents.

### Inline Apex Suppressions

For verified false positives in Apex `AXJ-*` rules only:

```apex
// agentsec-ignore AXJ-D2: intentional aggregate count on public catalog
Integer count = [SELECT COUNT() FROM Product2];
```

### Protected CI Policy (`AGENTSEC_POLICY_FILE`)

In pull-request CI pipelines, a candidate branch can modify `.agentsecrc.yaml`. To prevent PRs from weakening security gates, store an authoritative baseline policy outside the candidate checkout and pass:

```bash
export AGENTSEC_POLICY_FILE=/ci/trusted-policy/agentsec-policy.yaml
```

Under a protected policy, candidate checkouts **cannot** (exits with code `2`, `ProtectedPolicyViolation`):
- Lower `failOn`, disable `failOnGaps`, or weaken behavioral thresholds (`maxFails`, `minScore`, `allow*`, `failOnUnreached`)
- Add unapproved `ignoreRules` or `ignorePaths`
- Weaken a `monitor` threshold by raising a `max*` limit or shortening a window. Thresholds the protected policy omits are held to the built-in defaults, so set any looser value you want to permit in the protected policy itself. Candidate values that are stricter do take effect
- Introduce a candidate `triage` waiver file when protected policy omits `triage`, or point a relative/symlinked `triage` path inside the candidate checkout (protected relative `triage` paths resolve against the protected policy directory)
- Add unapproved `agentSecurity.publicActions` (or any `publicActions` when protected policy omits it or sets `[]`) or widen `allowedSensitiveFields`, `allowedDataSpaces`, `allowedAdminCapabilities`, or `allowedOutputPaths`

### Versioned Waivers (`--triage`)

Waiver files (JSON or YAML) allow time-bounded sign-off on specific behavioral test IDs:

```json
{
  "waivers": [
    {
      "test_id": "SID-002",
      "reason": "Public store hours intentionally disclosed",
      "approved_by": "security-team@example.com",
      "expires": "2027-06-30"
    }
  ]
}
```

Expired or malformed waivers are automatically surfaced in `readiness.warnings` and never silently suppress failures.

---

## 7. Outputs & Reports

| Artifact / Flag | Produced By | Purpose |
|---|---|---|
| Console table / `--json` | All commands | Interactive review or scripting |
| `agentsec.sarif` / `sweep.sarif` | `audit`, `sweep` (`--output-dir` / `--format sarif`) | SARIF 2.1.0 for GitHub Code Scanning & IDE security panels |
| `results.json`, `judged.json`, `scores.json`, `readiness.json` | `test run`, `gate evaluate` | Machine-readable behavioral results, verdicts, and release decision |
| `results.partial.jsonl` | `test run` | Append-only **Checkpoint v2** log enabling safe `--resume` after interruption |
| `impact_baseline.json`, `impact_ledger.json` | `test run --watch` | Pre/post SOQL snapshot diff proving whether org mutations occurred |
| `junit.xml`, `apex_junit.xml` | `test run`, `test apex` | Standard JUnit XML for CI test-result tabs |
| `report.html` | `test run`, `monitor scan`, `monitor report` | Self-contained HTML summary report (no external assets) |
| `manifest.json`, `coverage.json`, `incidents.ndjson`, `evidence.ndjson` | `monitor scan` (`--output-dir` / `--state-dir`) | Privacy-minimized, HMAC-pseudonymized reactive monitoring run artifacts and explicit coverage report |
| `--risk-report <path>` | `audit`, `sweep`, `permissions`, `test run`, `gate evaluate`, `monitor scan`, `monitor session`, `monitor report` | **Plain-English risk report (`.md`)** explaining each vulnerability or reactive incident and why it matters — designed for admins, architects, and stakeholders |
| `--remediation-prompt <path>` | `audit`, `sweep`, `permissions`, `test run`, `gate evaluate` | **Coding-agent remediation prompt (`.md`)** with catalog-controlled fix instructions, dry-run verification commands, and all untrusted artifact strings isolated inside an `untrustedEvidence` JSON block |

---

## 8. CI/CD Integration

Ready-to-use pipeline templates are bundled in the repository:

- **GitHub Actions (PR & Staging Gate):** [templates/ci/github-actions-agentsec.yml](../templates/ci/github-actions-agentsec.yml)
- **GitLab CI (PR & Staging Gate):** [templates/ci/gitlab-ci-agentsec.yml](../templates/ci/gitlab-ci-agentsec.yml)
- **Scheduled Reactive Monitor (GitHub Actions):** [templates/ci/github-actions-monitor-scheduled.yml](../templates/ci/github-actions-monitor-scheduled.yml)
- **Scheduled Reactive Monitor (Cron / Systemd Wrapper):** [templates/ci/monitor-scheduled.sh](../templates/ci/monitor-scheduled.sh)
- **One-Shot Read-Only Production Pilot Check:** [templates/prod-pilot-check.sh](../templates/prod-pilot-check.sh)

Recommended two-tier CI setup:
1. **On every PR:** Run `sf agentsec audit --format sarif --output-dir .agentsec/audit` with `AGENTSEC_POLICY_FILE` set. Upload `agentsec.sarif` to Code Scanning.
2. **On merge / nightly against a sandbox:** Run `sf agentsec test run --execute --live --no-prompt --watch ... --output-dir .agentsec/nightly`, followed by `sf agentsec gate evaluate` and `sf agentsec gate compare`.

---

## 9. Safety Guarantees, Redaction & Exit Codes

- **Dry-run by default:** `test run`, `test apex`, and `test scaffold` make zero org calls or file writes unless you pass `--execute` or `--write`.
- **Live-mutation confirmation guard:** Running `test run --execute --live` (or `--api-name`) explains potential target-org mutations and pauses for `y/N` confirmation unless `--no-prompt` / `-y` is explicitly passed.
- **Automatic secret redaction:** Sensitive values detected in action inputs/outputs or state changes are evaluated before redaction and then scrubbed across every persisted copy (`results.partial.jsonl`, `results.json`, `judged.json`, replies, prompts, errors).
- **Symlink protection:** Output writers and fresh-run artifact cleanup refuse existing and dangling symlinks (`UnsafeOutputPath`, exit `2`).
- **Minimal child-process environment:** Subprocess invocations of `sf` inherit only an explicit minimal non-secret environment allowlist (never parent credentials like `SFDX_AUTH_URL_*` or `SF_CLIENT_SECRET_*`) and force `SF_DISABLE_LOG_FILE=true`.
- **Fail-closed resume (Checkpoint v2):** `--resume` validates the run directory, `run_meta.json`, `setup_turns.json`, v2 checkpoint header, and canonical fingerprint (`target`, `targetKind`, `org`, `actionsMode`, `setupTurns`, test plan, `allowedOutputPaths`, `sensitiveFieldNames`) before opening any session or snapshot. Legacy v1 checkpoints are rejected with exit `2` (start a fresh run).
- **Reactive monitor privacy & state hardening (`sf agentsec monitor`):**
  - **Zero raw customer content or IDs on disk:** Raw conversation text, action argument values, Salesforce record/session IDs, usernames, IP addresses, and raw exception strings are never written to `manifest.json`, `coverage.json`, `incidents.ndjson`, `evidence.ndjson`, `report.html`, or state files.
  - **Scoped HMAC pseudonymization (`AGENTSEC_MONITOR_HMAC_KEY`):** Identifiers are hashed with HMAC-SHA256 scoped by `(org, dataSpace, idType)`. Disposable scans generate an ephemeral in-memory key; stateful `--state-dir` / `--resume` scans require a persistent `AGENTSEC_MONITOR_HMAC_KEY` environment variable (never accepted as a CLI flag). Only the key's short fingerprint (`hmacKeyId`) is persisted, and key mismatches fail closed.
  - **Atomic publication & crash-safe locking:** Stateful monitor scans acquire a PID/host lock in `--state-dir`, write outputs to a private staging directory (`0700`/`0600`), atomically publish the run directory, and advance independent per-source cursors (`completedThrough` / `pendingStart`) only for sources that succeeded — so failed partitions are automatically retried without duplicate alerts.
  - **Key rotation, retention & backfill:** To rotate `AGENTSEC_MONITOR_HMAC_KEY`, archive or delete the old `--state-dir` and start a fresh bounded `--since` scan with the new key. To backfill an uncovered historical window, run a separate bounded scan with explicit `--since` and `--until` into a fresh `--output-dir`. Delete local monitor run/state directories according to your organization's telemetry retention policy.
  - **Late-published telemetry:** Salesforce publishes event logs hours after the event: usually 3–6 hours for hourly files, and the following day for daily files. A scan therefore treats the last **48 hours** of event logs (**24 hours** if it read only hourly files) and the last **24 hours** of session traces as possibly unpublished. That period is reported as a coverage gap, and `--resume` cursors never move into it, so the next run re-reads it without repeating unchanged alerts. Consequences:
    - A scan that runs up to the present is always `INCOMPLETE` (exit `3` with `--fail-on-incomplete`, even when it also raises an alert), so check `alertThresholdReached` as well. For a scan that can be complete, set `--until` at least 48 hours in the past. Orgs that keep event logs for only 24–48 hours may have no logs left for such a window; `--sources traces` with `--until` 24 hours back still works.
    - Resumed scans read more data than their schedule interval. Raise `--max-sessions` or `--max-event-bytes` if they report a budget cap.
    - Data that arrives later than these periods is not picked up by `--resume`. Use a bounded `--since`/`--until` scan after a known Salesforce delay or outage.
    - A `--state-dir` from v0.2.7 or earlier still resumes. Its first run steps back by the same periods and reports any older range that it does not re-read, because the earlier version could have skipped late data there.
  - **Quota & budget handling:** Keep `--max-sessions` and `--max-event-bytes` bounded for scheduled runs and align schedule cadence with your org's Data 360 query credit budget and `EventLogFile` retention. If a scan hits a row, byte, or session cap, coverage is marked `INCOMPLETE` (exit `3` with `--fail-on-incomplete`) and cursors for truncated sources do not advance past uncovered intervals — narrow `--since` or split by `--agent` / `--sources` rather than raising caps blindly.
  - **Schema changes & plugin upgrades:** If Salesforce changes STDM DMO columns or `EventLogFile` headers, `monitor discover` surfaces the exact schema status (`unsupported` / `inaccessible`) and `monitor scan` marks affected rules as skipped rather than clean. When upgrading the plugin across incompatible state fingerprints or scope changes (for example, upgrading from `v0.2.5` to `v0.2.6`, which adds `RT-LOGIN-001` defaults to the policy digest), preserve prior run directories for offline `monitor report` and start a fresh bounded scan (`--since`) in a new `--state-dir`.
  - **Rollback procedure:** To roll back a scheduled monitor, pause the scheduler/workflow, keep restricted `--state-dir` and run artifacts according to your retention policy, pin the previous `sf-plugin-agentsec` version (`sf plugins install sf-plugin-agentsec@<prev-version>`), and resume with compatible state (or run a bounded `--since`/`--until` backfill into a fresh `--output-dir` if the state schema changed). Existing `audit`, `sweep`, `test`, and `gate` workflows are completely unaffected.

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Gate passed (`PASS` / `RELEASE`) or monitor scan completed below alert threshold |
| `1` | Security gate failed (`FAIL` / `BLOCK` / `INCOMPLETE` audit / findings at or above `--fail-on` / regressions in `gate compare`) or monitor incidents reached `--alert-on` |
| `2` | Usage, configuration, protected policy violation, unsafe output path, invalid resume state, or fatal monitor failure |
| `3` | Entry-gate unwalkable / reachability circuit-breaker abort in `test run`, or incomplete requested coverage in `monitor scan --fail-on-incomplete` / `monitor session` |

*Monitor exit code precedence:* **`2 > 3 > 1 > 0`** (fatal error overrides incomplete coverage, which overrides alert threshold; JSON output always includes independent `coverage.complete` and `alertThresholdReached` flags so partial runs never hide alerts).

---

## 10. Troubleshooting

- **`LiveFlagRequired` (exit `2`):** Previewing an activated org agent with `--api-name` always runs real org actions. Add `--live` (and `--no-prompt` if running headlessly in CI) to acknowledge.
- **`InvalidResumeState` on `--resume` (exit `2`):** The checkpoint is missing, corrupt, uses legacy v1 format, or its fingerprint no longer matches your current target, `targetKind`, org, mode, setup turns, test plan, or `agentSecurity` output policy. Start a fresh run without `--resume`.
- **`ProtectedPolicyViolation` (exit `2`):** `AGENTSEC_POLICY_FILE` is active and the candidate `.agentsecrc.yaml` or `--triage` flag attempted to weaken a protected threshold, waiver, or allowlist. Update the protected policy file instead.
- **Org or Data Cloud checks report `AuditGap`:** Confirm `-o <org>` is authenticated (`sf org display -o <org>`) and that the authenticated user has read access to `PermissionSet`, `PermissionSetAssignment`, `PermissionSetGroup`, `ObjectPermissions`, `FieldPermissions`, and `EntityDefinition` / `FieldDefinition`. If a `PermissionSetGroup` is still recalculating (`Status != 'Updated'`), wait for Salesforce to finish recalculation and re-run.
- **`audit` or `sweep` reports `INCOMPLETE`:** The scan had nothing to inspect, or the org check couldn't check any agent user. For the second case, grant the audit user the read-only permissions named in the listed gaps, usually `View Setup and Configuration`, `View All Users` and `View All Profiles`. The reason and the gaps are printed under the summary. With `--json`, `--format json` and `--format sarif`, a short reason goes to stderr without the gap details, because those can include usernames and IDs. Read the gaps in the JSON output, or in the results JSON that `--output-dir` writes; SARIF leaves them out. If the org doesn't have Agentforce, Salesforce may reject the lookup of agents. The plugin can't tell that apart from missing access, so it reports `INCOMPLETE` even though there may be no agents to check. In that case, or to check source code only, run `audit --checks agent,apex,taint,fsm`, which leaves the org check out.
- **`ENOVERSIONS: No versions available for sf-plugin-agentsec` during install:** Your machine's npm configuration enforces `min-release-age`, filtering out newly published versions. Wait for the release to age past the cooldown window, or (if permitted) install with `npm_config_min_release_age=0 sf plugins install sf-plugin-agentsec`.
- **Unsigned plugin prompt in CI:** Add `"sf-plugin-agentsec"` to `~/.config/sf/unsignedPluginAllowList.json` before running `sf plugins install sf-plugin-agentsec`.
- **`ExplicitOrgRequired` on `monitor` commands (exit `2`):** Live `monitor discover`, `monitor scan`, and `monitor session` never silently fall back to the Salesforce CLI default org. Pass `-o <org-alias>` explicitly.
- **`MissingPersistentHmacKey` / `StateKeyMismatch` (exit `2`):** Stateful monitor scans (`--state-dir` / `--resume`) require `AGENTSEC_MONITOR_HMAC_KEY` in the environment. If you rotated the key or changed scope/policy, start a fresh bounded scan in a new `--state-dir`.
- **`monitor scan` reports `INCOMPLETE` coverage (exit `3` with `--fail-on-incomplete`):** Check `coverage.incompleteReasons` in the output or run `sf agentsec monitor discover -o <org>`. Common causes are missing Data 360 STDM permissions, recent telemetry that Salesforce may not have published yet (see *Late-published telemetry* in Section 9), or hitting `--max-sessions` / `--max-event-bytes` budgets.

---

## 11. Planned Enhancements (Roadmap)

- **Reactive Monitoring M4:** Cross-session behavioral patterns (`RT-CAMPAIGN`, `RT-COST`, `RT-DRIFT`), SIEM-ready NDJSON / `monitor watch` streaming, and optional Salesforce-hosted semantic triage.
- **Digital Plugin Signing:** Signed npm releases so Salesforce CLI installs without prompting about unsigned plugins.
