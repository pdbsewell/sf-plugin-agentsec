# summary

Run defensive Apex *SecurityTest @isTest classes in a target Salesforce org and gate CI/CD release readiness.

# description

Discovers *SecurityTest.cls classes (or runs explicit --class names) via Salesforce's native `sf apex run test`, outputs structured JSON and JUnit XML, and optionally merges pass/fail outcomes into an existing Agentforce readiness.json release gate. Runs in dry-run preview mode unless --execute is passed.

# examples

- <%= config.bin %> <%= command.id %> --project-dir ~/code/capstone
- <%= config.bin %> <%= command.id %> --class GetOrderStatusTest -o capstone --execute --output-dir ~/code/capstone/.agentsec/apex-tests
- <%= config.bin %> <%= command.id %> --class GetOrderStatusSecurityTest -o capstone --execute --merge-readiness ~/code/capstone/.agentsec/smoke/readiness.json

# flags.project-dir.summary

Salesforce DX project root directory (defaults to current working directory).

# flags.tests-dir.summary

Directory to scan for *SecurityTest.cls files (defaults to --project-dir).

# flags.class.summary

Specific Apex @isTest class name(s) to execute (repeatable; overrides auto-discovery).

# flags.execute.summary

Actually invoke `sf apex run test` against --target-org (defaults to dry-run preview).

# flags.output-dir.summary

Directory where apex_security_tests.json and apex_junit.xml artifacts are written.

# flags.merge-readiness.summary

Path to an existing readiness.json file to fold Apex security test failures into the release decision.
