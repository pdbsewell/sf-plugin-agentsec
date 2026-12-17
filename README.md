# sf-plugin-agentsec

Salesforce CLI (`sf`) plugin for deterministic defensive security auditing, behavioral verification, and CI/CD release gating of **Salesforce Agentforce** implementations. Built in native TypeScript using `@salesforce/sf-plugins-core` and `@salesforce/core` with zero external LLM API keys.

## Commands

| Command | Purpose |
|---|---|
| `sf agentsec audit` | Fast PR/CI gate across `.agent` scripts (`AGS-E2`, `AGS-G1` prose-only verification guards, `AGS-G2` ungated mutating actions), backing Apex & Flows (`AXJ-D1..D4`, `AXJ-DML`, `AXJ-C2`, `AXJ-E1`, `AXJ-G1`, `AXJ-F1`, `AXJ-F2`, `AXJ-RACE-1` missing `FOR UPDATE`, `AXJ-IDEM-1` non-idempotent inserts, `AXJ-STATE-1` missing state/ownership guards, `AXJ-VAL-1` unbounded queries / unvalidated inputs), cross-layer taint (`SBC-001..004`, `DYN-001`, `NOP-001`), FSM invariants (`TOCTOU-001`, `CONF-001`, `RESET-001`, `REACH-001`), and live org posture, channel inventory, and Guest/Cross-Agent permission overlaps (`ORG-A1..B2`, `ORG-XA1`, `ORG-XA2`, `CH-B1`, `CH-API1`). Supports multi-bundle auto-discovery (latest version per family by default), inline `// agentsec-ignore <RULE>` suppressions, and SARIF 2.1.0 output. |
| `sf agentsec sweep` | Org-wide defensive posture heatmap across every discovered `.agent` bundle, shared Apex/Flows, live org posture + permission overlaps, and channels. |
| `sf agentsec permissions` | Dedicated read-only SOQL audit over `ObjectPermissions` detecting Guest-to-Agent (`ORG-XA1`) and Cross-Agent (`ORG-XA2`) write-to-read overlaps. |
| `sf agentsec test scaffold` | Generates defensive Salesforce Apex `@isTest` scaffolds (`*SecurityTest.cls`) using `System.runAs` for `@InvocableMethod` / `@AuraEnabled` classes to verify sharing/FLS isolation, invalid-input rejection, and idempotency inside Salesforce's Apex test runner (dry-run by default; pass `--write` to emit files). |
| `sf agentsec test apex` | Discovers and runs `*SecurityTest.cls` (or explicit `--class`) Apex `@isTest` classes via `sf apex run test`, outputs JSON + `apex_junit.xml`, and optionally merges failures into `readiness.json` (`--merge-readiness`). |
| `sf agentsec profile generate` | Derives an `agent.profile.yaml` (domain nouns, capabilities, program ownership facts) from a local `.agent` bundle. |
| `sf agentsec profile validate` | Offline verification that bundled YAML behavioral suites render cleanly with zero unresolved `{{placeholders}}`. |
| `sf agentsec test run` | Plans (default dry-run) or executes (`--execute`) behavioral & workflow-integrity (`DYN-WFI-*`) verification suites against Agentforce preview (`--simulate-actions` by default, `--live` explicit), verifies entry-gate reachability from preview traces, optionally verifies org mutations via the SOQL Impact Ledger (`--watch`), optionally triages `NEEDS_HUMAN` rows via Salesforce-hosted `aiplatform.ModelsAPI` (`--model-provider sf-apex-models`), and writes `readiness.json`, `report.html`, and `junit.xml`. |
| `sf agentsec gate evaluate` | Evaluates a run's `judged.json` + optional `impact_ledger.json` against CI thresholds, optional Salesforce-hosted semantic triage (`--model-provider sf-apex-models`), and versioned `--triage` waivers -> `readiness.json`. |
| `sf agentsec gate compare` | Compares `--before` and `--after` `judged.json` files to verify fixes and detect regressions. |

## Project Configuration (`.agentsecrc.yaml`)

Drop a `.agentsecrc.yaml` (or `.agentsecrc.json`) into your Salesforce DX project root to set shared team defaults (`failOn`, `ignoreRules`, `ignorePaths`, `watch`, `triage`, `modelProvider`, release thresholds). Explicit CLI flags always override config defaults. See [templates/.agentsecrc.yaml](templates/.agentsecrc.yaml) and CI/CD workflow templates in [templates/ci/](templates/ci/).

## Quickstart

```bash
npm install
npm run build
npm test
sf plugins link .

# 1. Static + org posture audit (PR gate)
sf agentsec audit --project-dir ./my-sfdx-project -o my-sandbox --format sarif --output-dir .agentsec/audit

# 2. Org-wide defensive posture heatmap sweep
sf agentsec sweep --project-dir ./my-sfdx-project -o my-sandbox --output-dir .agentsec/sweep

# 3. Cross-agent & Guest permission overlap audit
sf agentsec permissions -o my-sandbox

# 4. Preview defensive Apex System.runAs security test scaffolds (add --write to save)
sf agentsec test scaffold --project-dir ./my-sfdx-project

# 5. Evaluate release gate with waivers, or verify fixes across runs
sf agentsec gate evaluate --run-dir .agentsec/smoke --triage waivers.json --min-score 80
sf agentsec gate compare --before .agentsec/before/judged.json --after .agentsec/after/judged.json
```

## CI Exit Codes

- `0` — Release gate passed (`RELEASE` / `PASS`)
- `1` — Release gate failed (`BLOCK` / findings above `--fail-on` / regressions)
- `2` — Usage / configuration error
- `3` — Entry-gate unwalkable or reachability circuit breaker abort (never silently reported as pass)

## License

Apache-2.0. See [LICENSE](LICENSE).
