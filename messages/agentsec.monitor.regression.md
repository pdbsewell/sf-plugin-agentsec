# summary

Generate a sanitized, human-review-required synthetic behavioral regression YAML draft from saved monitor incidents (offline).

# description

Maps selected reactive monitor incidents to existing behavioral YAML templates using synthetic `{{placeholder}}` syntax (never copying raw customer text, identifiers, model instructions, or action arguments), validates the generated YAML offline against `profile validate`, and never calls a live agent.

# examples

- Generate a regression draft for a specific incident:

  <%= config.bin %> <%= command.id %> --run-dir .agentsec/monitor/run-01 --incident inc_abc123 -f .agentsec/draft-regression.yaml

- Generate a regression draft for all incidents in a saved run using a custom profile:

  <%= config.bin %> <%= command.id %> --run-dir .agentsec/monitor/run-01 --profile ./agent.profile.yaml -f .agentsec/draft-regression.yaml

# flags.run-dir.summary

Saved monitor run directory containing manifest.json, coverage.json, incidents.ndjson, and evidence.ndjson.

# flags.incident.summary

Incident ID(s) to include in the regression draft (repeatable; defaults to all incidents in the run).

# flags.profile.summary

Optional agent.profile.yaml path used for offline placeholder validation.

# flags.output.summary

Output path for the generated synthetic regression YAML file (prints to stdout if omitted).
