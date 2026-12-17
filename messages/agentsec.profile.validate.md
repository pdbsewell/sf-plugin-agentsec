# summary

Validate that security payloads render cleanly with a given agent profile.

# description

Offline verification that all bundled YAML payloads (and any --extra-payloads files) parse cleanly and leave zero unresolved {{placeholder}} tokens when rendered against the specified profile or defaults. Sends zero network traffic.

# examples

- <%= config.bin %> <%= command.id %>
- <%= config.bin %> <%= command.id %> --profile order-helper.profile.yaml --extra-payloads dyn-axj.yaml

# flags.profile.summary

Path to an agent profile YAML file (defaults to bundled neutral defaults).

# flags.extra-payloads.summary

Additional YAML payload files to validate alongside the bundled corpus.
