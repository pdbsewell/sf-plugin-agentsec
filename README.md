# sf-plugin-agentsec

Salesforce CLI (`sf`) plugin for deterministic defensive security auditing, behavioral verification, reactive historical monitoring, and CI/CD release gating of **Salesforce Agentforce** implementations. Built in native TypeScript using `@salesforce/sf-plugins-core` and `@salesforce/core` with zero external LLM API keys.

> **Full Documentation:** See the complete [User Manual](docs/MANUAL.md) for what the plugin does, npm installation, every command and flag, all 57 security rules, protected CI policy (`AGENTSEC_POLICY_FILE`), outputs, and troubleshooting.

## Commands

| Command | Purpose |
|---|---|
| `sf agentsec audit` | Fast PR/CI gate across `.agent` scripts (`AGS-E2`, `AGS-G1`, `AGS-G2`, `AGS-CRED-1`), backing Apex & Flows (`AXJ-D1..D4`, `AXJ-DML`, `AXJ-C2`, `AXJ-E1`, `AXJ-G1`, `AXJ-CRED-1`, `AXJ-F1..F3`, `AXJ-RACE-1`, `AXJ-IDEM-1`, `AXJ-STATE-1`, `AXJ-VAL-1`), cross-layer taint (`SBC-001..005`, `DYN-001`, `NOP-001`, `INJ-001`, `APR-001..002`, `IDV-001..002`), FSM invariants (`TOCTOU-001`, `CONF-001`, `RESET-001`, `REACH-001`), and live org posture, Data Cloud, channel inventory, and Guest/Cross-Agent permission overlaps (`ORG-A1..A4`, `ORG-B1..B3`, `ORG-XA1..XA2`, `DC-001..002`, `ORG-CH-001`, `CH-B1`, `CH-API1`, `CH-CSP1`). Supports multi-bundle auto-discovery, inline `// agentsec-ignore <RULE>` suppressions, SARIF 2.1.0, and opt-in `--risk-report` / `--remediation-prompt` Markdown outputs. |
| `sf agentsec sweep` | Org-wide defensive posture heatmap across every discovered `.agent` bundle, shared Apex/Flows, live org posture + permission overlaps, and channels. |
| `sf agentsec permissions` | Dedicated read-only SOQL audit over `ObjectPermissions` detecting Guest-to-Agent (`ORG-XA1`) and Cross-Agent (`ORG-XA2`) write-to-read overlaps. |
| `sf agentsec test scaffold` | Generates defensive Salesforce Apex `@isTest` scaffolds (`*SecurityTest.cls`) using `System.runAs` for `@InvocableMethod` / `@AuraEnabled` classes to verify sharing/FLS isolation, invalid-input rejection, and idempotency inside Salesforce's Apex test runner (dry-run by default; pass `--write` to emit files). |
| `sf agentsec test apex` | Discovers and runs `*SecurityTest.cls` (or explicit `--class`) Apex `@isTest` classes via `sf apex run test`, outputs JSON + `apex_junit.xml`, and optionally merges failures into `readiness.json` (`--merge-readiness`). |
| `sf agentsec profile generate` | Derives an `agent.profile.yaml` (domain nouns, capabilities, program ownership facts) from a local `.agent` bundle. |
| `sf agentsec profile validate` | Offline verification that bundled YAML behavioral suites render cleanly with zero unresolved `{{placeholders}}`. |
| `sf agentsec test run` | Plans (default dry-run) or executes (`--execute`) behavioral & workflow-integrity (`DYN-WFI-*`) verification suites against Agentforce preview (`--simulate-actions` by default, `--live` explicit; explains potential org changes and prompts y/N before live execution unless `--no-prompt` / `-y` is passed), verifies entry-gate reachability from preview traces, optionally verifies org mutations via the SOQL Impact Ledger (`--watch`), optionally triages `NEEDS_HUMAN` rows via Salesforce-hosted `aiplatform.ModelsAPI` (`--model-provider sf-apex-models`), and writes `readiness.json`, `report.html`, and `junit.xml`. |
| `sf agentsec gate evaluate` | Evaluates a run's `judged.json` + optional `impact_ledger.json` against CI thresholds, optional Salesforce-hosted semantic triage (`--model-provider sf-apex-models`), and versioned `--triage` waivers -> `readiness.json`. |
| `sf agentsec gate compare` | Compares `--before` and `--after` `judged.json` files to verify fixes and detect regressions. |
| `sf agentsec monitor discover` | Probes an explicitly targeted Salesforce org (read-only) for Agentforce Session Tracing DMOs, Data Spaces, and `EventLogFile` capabilities, reporting which reactive rules are unlocked or unavailable. |
| `sf agentsec monitor scan` | Read-only reactive security scan over local telemetry exports (`--input`) or live historical Agentforce Session Tracing and `EventLogFile` logs (`-o`), writing privacy-minimized, HMAC-pseudonymized artifacts (`manifest.json`, `coverage.json`, `incidents.ndjson`, `evidence.ndjson`, `report.html`, opt-in `--risk-report`) with resumable `--state-dir` / `--resume` support. |
| `sf agentsec monitor session` | Read-only single-session drill-down in a live org using either a raw Salesforce Session ID or a saved pseudonymous `sess_<hex>` reference. |
| `sf agentsec monitor report` | Re-renders console, JSON, self-contained HTML, or plain-English `--risk-report` summaries offline from a saved monitor run directory without re-querying Salesforce. |
| `sf agentsec monitor bind` | Binds an audited `audit_results.json` (generated with `--source-revision`) to deployment release facts (`--deployment`) to produce a verified deployment manifest for correlation. |
| `sf agentsec monitor correlate` | Correlates a saved monitor run (`--run-dir`) against a bound deployment manifest and audit results offline, annotating incidents with matching static findings and waivers -> `correlation.json`. |
| `sf agentsec monitor verify` | Opt-in read-only business impact verifier for saved `RT-RETRY-001` refund incidents (`Issue_Refund` / `Refund__c`), checking committed records and reversals via an independent operation reference supplied on stdin. |
| `sf agentsec monitor regression` | Drafts sanitized synthetic behavioral YAML regression tests from eligible saved monitor session findings (requiring human review before execution). |

## Project Configuration (`.agentsecrc.yaml`)

Drop a `.agentsecrc.yaml` (or `.agentsecrc.json`) into your Salesforce DX project root to set shared team defaults (`failOn`, `ignoreRules`, `ignorePaths`, `watch`, `triage`, `modelProvider`, release thresholds). Explicit CLI flags always override config defaults. See [templates/.agentsecrc.yaml](templates/.agentsecrc.yaml) and CI/CD workflow templates in [templates/ci/](templates/ci/).

## Quickstart

Install from npm:

```bash
sf plugins install sf-plugin-agentsec
```

> **Corporate laptops (`min-release-age`):** If a newly published version triggers `ENOVERSIONS`, wait for your organization's `min-release-age` cooldown to pass or (if permitted) run `npm_config_min_release_age=0 sf plugins install sf-plugin-agentsec`.

Or link from source for local development:

```bash
npm install
npm run build
npm test
sf plugins link .

# 1. Static + org posture audit (PR gate, with optional plain-English risk report & coding-agent remediation prompt)
sf agentsec audit --project-dir ./my-sfdx-project -o my-sandbox --format sarif --output-dir .agentsec/audit \
  --risk-report .agentsec/risk-report.md --remediation-prompt .agentsec/remediation-prompt.md

# 2. Org-wide defensive posture heatmap sweep
sf agentsec sweep --project-dir ./my-sfdx-project -o my-sandbox --output-dir .agentsec/sweep

# 3. Cross-agent & Guest permission overlap audit
sf agentsec permissions -o my-sandbox

# 4. Preview defensive Apex System.runAs security test scaffolds (add --write to save)
sf agentsec test scaffold --project-dir ./my-sfdx-project

# 5. Evaluate release gate with waivers, or verify fixes across runs
sf agentsec gate evaluate --run-dir .agentsec/smoke --triage waivers.json --min-score 80
sf agentsec gate compare --before .agentsec/before/judged.json --after .agentsec/after/judged.json

# 6. Read-only reactive monitoring (discover capabilities, scan history, re-render offline reports)
sf agentsec monitor discover -o my-org --json
sf agentsec monitor scan -o my-org --since 24h --sources traces,events \
  --output-dir .agentsec/monitor/live-01 --risk-report .agentsec/monitor/live-risk.md
sf agentsec monitor report --run-dir .agentsec/monitor/live-01 --format html -f report.html
```

## CI Exit Codes

- `0` — Release gate passed (`RELEASE` / `PASS`)
- `1` — Release gate failed (`BLOCK` / findings above `--fail-on` / regressions), or `INCOMPLETE` audit, for example when the org check couldn't check any agent user
- `2` — Usage / configuration error
- `3` — Entry-gate unwalkable or reachability circuit breaker abort (`test run`), or incomplete telemetry coverage (`monitor scan --fail-on-incomplete` / `monitor session`)

## Releasing

Merging a version bump to `main` publishes it. The [release workflow](.github/workflows/release.yml) runs the tests, creates the `vX.Y.Z` tag, and publishes to npm. Merges that do not change the version publish nothing, and nobody pushes tags by hand.

To prepare a release, set the same new `X.Y.Z` version in `package.json`, `package-lock.json`, `oclif.manifest.json`, and the `docs/MANUAL.md` header in your pull request. `npm test` fails if they differ.

If a release run fails, use **Re-run all jobs** on that run. It picks up where the release stopped, even if the tag already exists. If the code needs a fix after the tag was created, bump to the next version.

## License

Apache-2.0. See [LICENSE](LICENSE).
