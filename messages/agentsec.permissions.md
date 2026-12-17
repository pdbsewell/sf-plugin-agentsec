# summary

Audit live Salesforce ObjectPermissions for Guest-to-Agent and Cross-Agent write/read overlaps.

# description

Read-only SOQL audit across active Einstein Agent Users and Guest Users to detect SObjects where an unauthenticated Guest User or another Agent can Create/Edit records that an Agentforce user can Read (ORG-XA1 / ORG-XA2).

# examples

- <%= config.bin %> <%= command.id %> -o my-sandbox
- <%= config.bin %> <%= command.id %> -o my-sandbox --fail-on high --json

# flags.fail-on.summary

Minimum severity threshold that causes the command to exit with code 1.
