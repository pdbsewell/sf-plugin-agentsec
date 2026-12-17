# summary

Compare before/after judged test runs to verify fixes and detect regressions.

# description

Compares two judged.json files to identify fixed vulnerabilities, newly introduced regressions, and still-failing tests. Exits 0 only when zero regressions and zero still-failing tests remain.

# examples

- <%= config.bin %> <%= command.id %> --before .agentsec/baseline/judged.json --after .agentsec/latest/judged.json

# flags.before.summary

Path to baseline judged.json file.

# flags.after.summary

Path to new/post-fix judged.json file.

# flags.allow-missing.summary

Allow tests present in --before to be absent from --after without failing the comparison.
